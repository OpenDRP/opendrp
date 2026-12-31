"""Short lived, audience-private acceleration of repeated PostgreSQL reads.

An operator installs the write fence in a closed installation. The default
schema has no triggers and therefore always runs the full projection.
"""
from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Lock
from weakref import WeakKeyDictionary

from sqlalchemy import text

from app.core.config import settings
from app.core.session_policy import utc
from app.models.evidence import now

WINDOW = timedelta(seconds=30)
# A moving dashboard must prove that no bucket changes during the entire
# reuse interval. Limit that proof and the cached result to the same short
# interval so an upcoming SLA transition need not disable reuse for 30 s.
PANEL_WINDOW = timedelta(seconds=5)
# All relations used by access_projection, collection_visible, the page,
# queue, and K01-K14. Authorization itself is always queried afresh.
_TABLES = (
    "assets", "drp_breaches", "drp_findings", "drp_phishing_domains",
    "dns_security_observations", "source_observations", "ops_scope",
    "ops_link", "ops_incident", "ops_cycle", "ops_task", "ops_fact",
    "ops_inbox", "ops_intent", "ops_state",
)


async def install_read_fence(db):
    """Explicit maintenance step under the schema owner, never in an HTTP path.

    DDL serializes with writers. Every change, even raw SQL and cascades,
    replaces a transactional marker. Compaction skips concurrent writers.
    The *entire set* is compared, never max(sequence) or notification time.
    """
    if settings.APP_ENV not in ("test", "integration") or db.get_bind().dialect.name != "postgresql":
        raise RuntimeError("isolated PostgreSQL maintenance required")
    await db.execute(text("""
        CREATE OR REPLACE FUNCTION public.ops_mark_change() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $body$
        BEGIN
          DELETE FROM public.ops_read_clock
           WHERE nonce IN (SELECT nonce FROM public.ops_read_clock LIMIT 4
                           FOR UPDATE SKIP LOCKED);
          INSERT INTO public.ops_read_clock(nonce) VALUES (gen_random_uuid());
          RETURN NULL;
        END
        $body$
    """))
    for table in sorted(_TABLES):
        await db.execute(text(
            f"CREATE OR REPLACE TRIGGER ops_change AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.{table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION public.ops_mark_change()"
        ))
    await db.execute(text("INSERT INTO public.ops_read_clock(nonce) VALUES (gen_random_uuid())"))


_CHECK = text("""
    SELECT array_agg(nonce ORDER BY nonce)
    FROM public.ops_read_clock
    WHERE current_schema() = 'public'
      AND current_setting('session_replication_role') = 'origin'
      AND (SELECT count(*) FROM pg_catalog.pg_trigger t
           JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
           WHERE c.relname = ANY(CAST(:tables AS text[]))
             AND c.relnamespace = 'public'::regnamespace
             AND pg_catalog.pg_table_is_visible(c.oid)
             AND t.tgname='ops_change' AND t.tgenabled IN ('O','A')
             AND t.tgtype=60 AND t.tgqual IS NULL
             AND t.tgfoid=to_regprocedure('public.ops_mark_change()')) = :required
""")
_lock = Lock()
_engines: WeakKeyDictionary = WeakKeyDictionary()


async def _stamp(db):
    return await db.scalar(_CHECK, {"tables": list(_TABLES), "required": len(_TABLES)})


@dataclass
class Window:
    key: tuple
    markers: list
    at: datetime
    hit: dict | None = None
    lifetime: timedelta = WINDOW

    async def retain(self, g, result):
        if self.markers != await _stamp(g.db) or now() >= self.at + self.lifetime:
            return
        with _lock:
            entries = _engines.setdefault(g.db.get_bind(), OrderedDict())
            entries[self.key] = (self.markers, self.at, deepcopy(result))
            entries.move_to_end(self.key)
            while len(entries) > 16:
                entries.popitem(last=False)


async def lookup(g, q, operation, at):
    """An identical stamp is a new MVCC read of all input dependencies.

    Never reuse cursor pages, moving predicates, or uncommitted local work.
    A miss does not authorize anything. The query and final gate still run.
    """
    db = g.db
    if (db.get_bind().dialect.name != "postgresql" or q.cursor or q.overdue
            or q.phase or db.new or db.deleted or db.dirty):
        return None
    markers = await _stamp(db)
    if not markers:
        return None
    key = (g.rt.installation, g.rt.epoch, g.policy.revision, g.state.revision,
           g.license_version, g.core, g.sla, g.actor.id, g.actor.access_version,
           g.actor.role, g.actor.access_mode, g.binding.family_id, g.binding.method,
           frozenset((a, frozenset(v)) for a, v in g.rights.items()), frozenset(g.teams),
           operation, q.model_dump_json())
    window = Window(key, markers, at, lifetime=PANEL_WINDOW if operation == "metrics" else WINDOW)
    with _lock:
        prior = _engines.get(db.get_bind(), {}).get(key)
    if not prior:
        return window
    previous, then, values = prior
    if markers != previous or not then <= at < then + window.lifetime:
        return window
    result = deepcopy(values)
    if operation == "metrics":
        result["as_of"] = at
        if q.end is None:
            result.update(start=at - timedelta(days=30), end=at)
        for sample in result["values"]["K03"].values():
            if sample["n"]:
                for stat in ("median", "p95"):
                    sample[stat] = round(sample[stat] + (at - then).total_seconds(), 7)
    else:
        for row in result["items"]:
            row["overdue"] = bool(row["due"] and utc(row["due"]) < at)
            if row["phase"] == "risk_accepted" and row["risk_until"] and utc(row["risk_until"]) <= at:
                row["phase"] = "declared"
    window.hit = result
    return window
