"""Built-in DNS and TLS. The registry policy is shipped with the reviewed release."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote

import dns.resolver
import httpx
import structlog
from dns_common import MAX_OBSERVATIONS, DNSConnector, _domain, _env_int, _text
from opendrp_connector.network import resolve_public_ips
from opendrp_connector.provider import ProviderClient, ProviderLimits
from tls_probe import CONCURRENCY as TLS_PROBE_CONCURRENCY
from tls_probe import DEFAULT_MAX_PROBES as DEFAULT_TLS_MAX_PROBES
from tls_probe import MAX_MAX_PROBES as MAX_TLS_MAX_PROBES
from tls_probe import (
    build_argv,
    curl_version,
    read_chain,
    run_curl,
    version_is_sufficient,
)
from tls_probe import classify as classify_tls_probe
from tls_probe import parse_output as parse_curl_output
from tls_probe import parse_path as parse_tls_path
from tls_probe import parse_ports as parse_tls_ports

log = structlog.get_logger()

#: RDAP reports EPP statuses as prose (``client transfer prohibited``) while some
#: registries answer in camel case (``clientTransferProhibited``). Only the punctuation
#: and case differ, so one canonical token is stored and the core's registration rule
#: compares values instead of spellings.
_EPP_STATUS_STRIP = re.compile(r"[^a-z0-9]")
MAX_EPP_STATUSES = 20


def _epp_statuses(raw: object) -> list[str] | None:
    """The registration's EPP statuses as canonical tokens, or None if not answered.

    ``None`` and ``[]`` are deliberately different: an answer that carried no
    ``status`` member says nothing about the registration, while an empty list is a
    registry stating the domain holds no status at all - and losing a lock the domain
    previously had is exactly the transition worth reporting.
    """
    if not isinstance(raw, list):
        return None
    tokens = {
        _EPP_STATUS_STRIP.sub("", _text(item, 64).lower())
        for item in raw[:50]
        if isinstance(item, str)
    }
    return sorted(token for token in tokens if token)[:MAX_EPP_STATUSES]


@dataclass(frozen=True)
class Registry:
    host: str
    terms: str
    valid_until: datetime
    per_job: int
    interval_seconds: float
    cache_seconds: int


# Local, reviewed bootstrap snapshot. No runtime discovery or unreviewed redirects.
REGISTRIES: dict[str, Registry] = {}


class RDAPConnector(DNSConnector):
    SOURCE, NAME, JOB_TYPE = "rdap", "dns-rdap", "dns.rdap"

    async def collect(self, work, domains):
        return await self._run_rdap(domains)

    async def _rdap_lookup(self, client, domain, registry):
        host = registry.host
        addresses = await asyncio.to_thread(resolve_public_ips, host)
        if not addresses:
            return None, "rdap_destination_blocked"
        address = addresses[0]
        authority = f"[{address}]" if ":" in address else address
        provider = ProviderClient(http=client, limits=ProviderLimits(max_attempts=1))
        result = await provider.get_json(
            f"https://{authority}/domain/{quote(domain, safe='.-')}",
            headers={"Host": host, "Accept": "application/rdap+json, application/json"},
            timeout=self._client_timeout,
            extensions={"sni_hostname": host},
        )
        if result.response is not None and result.response.is_redirect:
            return None, "rdap_redirect_blocked"
        return result.payload, result.outcome

    async def _run_rdap(self, domains: list[str]) -> list[dict]:
        observations: list[dict] = []
        counts = {}
        skipped = 0
        cache = self.__dict__.setdefault("_rdap_cache", {})
        next_call = self.__dict__.setdefault("_next_call", {})
        async with httpx.AsyncClient(
            timeout=self._client_timeout, follow_redirects=False, trust_env=False
        ) as client:
            for domain in domains[:MAX_OBSERVATIONS]:
                registry = REGISTRIES.get(domain.rpartition(".")[2])
                if (
                    not registry
                    or registry.valid_until <= datetime.now(timezone.utc)
                    or not registry.terms.startswith("https://")
                    or _domain(registry.host) != registry.host
                    or registry.interval_seconds <= 0
                    or registry.per_job < 1
                    or registry.cache_seconds < 0
                ):
                    skipped += 1
                    continue
                cache_key = (registry, domain)
                cached = cache.get(cache_key)
                if cached and cached[0] > time.monotonic():
                    observations.append(cached[1])
                    continue
                host = registry.host
                if counts.get(
                    host, 0
                ) >= registry.per_job or time.monotonic() < next_call.get(host, 0):
                    self._errors.append("rdap_rate_limited")
                    continue
                counts[host] = counts.get(host, 0) + 1
                next_call[host] = time.monotonic() + registry.interval_seconds
                payload, error = await self._rdap_lookup(client, domain, registry)
                if error or not isinstance(payload, dict):
                    self._errors.append(error or "invalid_response")
                    continue
                if not any(
                    payload.get(k)
                    for k in ("events", "entities", "status", "secureDNS")
                ):
                    self._errors.append("rdap_no_data")
                    continue
                metadata = {"provider": "rdap"}
                expires_at = None
                events = payload.get("events")
                if isinstance(events, list):
                    for event in events[:20]:
                        if isinstance(event, dict) and event.get("eventAction") in {
                            "registration",
                            "expiration",
                            "last changed",
                        }:
                            date_value = event.get("eventDate")
                            if isinstance(date_value, str) and len(date_value) <= 64:
                                key = {
                                    "registration": "created",
                                    "expiration": "expires",
                                    "last changed": "updated",
                                }[event["eventAction"]]
                                metadata[key] = _text(date_value, 64)
                                if key == "expires":
                                    try:
                                        parsed_expiry = datetime.fromisoformat(
                                            date_value.replace("Z", "+00:00")
                                        )
                                        if parsed_expiry.tzinfo is None:
                                            parsed_expiry = parsed_expiry.replace(
                                                tzinfo=timezone.utc
                                            )
                                        expires_at = parsed_expiry.astimezone(
                                            timezone.utc
                                        ).isoformat()
                                    except ValueError:
                                        self._errors.append("invalid_expiry_date")
                registrar = None
                entities = payload.get("entities")
                if isinstance(entities, list):
                    for entity in entities[:50]:
                        if (
                            isinstance(entity, dict)
                            and isinstance(entity.get("roles"), list)
                            and "registrar" in entity["roles"]
                        ):
                            vcard = entity.get("vcardArray")
                            if (
                                isinstance(vcard, list)
                                and len(vcard) > 1
                                and isinstance(vcard[1], list)
                            ):
                                registrar = next(
                                    (
                                        _text(entry[3], 200)
                                        for entry in vcard[1][:100]
                                        if isinstance(entry, list)
                                        and len(entry) > 3
                                        and entry[0] == "fn"
                                    ),
                                    None,
                                )
                                break
                if registrar:
                    metadata["registrar"] = registrar
                statuses = _epp_statuses(payload.get("status"))
                if statuses is not None:
                    metadata["epp_status"] = statuses
                secure_dns = payload.get("secureDNS")
                if isinstance(secure_dns, dict) and isinstance(
                    secure_dns.get("delegationSigned"), bool
                ):
                    metadata["secure_dns"] = secure_dns["delegationSigned"]
                if len(metadata) == 1:
                    self._errors.append("rdap_no_data")
                    continue
                observations.append(
                    {
                        "observation_type": "rdap",
                        "subject": domain,
                        "record_type": "RDAP",
                        "value": domain,
                        "expires_at": expires_at,
                        "metadata": metadata,
                    }
                )
                if registry.cache_seconds:
                    if len(cache) >= MAX_OBSERVATIONS:
                        cache.pop(next(iter(cache)))
                    cache[cache_key] = (
                        time.monotonic() + registry.cache_seconds,
                        observations[-1],
                    )
        if len(domains) > MAX_OBSERVATIONS:
            self._errors.append("observation_limit_reached")
        if skipped:
            self._errors.append("rdap_registry_not_approved")
        self._scan_facts = {
            "unapproved_domains": skipped,
            "domains_scanned": sum(counts.values()),
        }
        if skipped == len(domains):
            self._scan_facts.update(
                status="skipped", reason="rdap_registry_not_approved"
            )
        return observations


class ResolverConnector(DNSConnector):
    SOURCE, NAME, JOB_TYPE = "resolver", "dns-resolver", "dns.resolver"

    async def collect(self, work, domains):
        return await self._run_resolver(domains)

    async def _run_resolver(self, domains: list[str]) -> list[dict]:
        observations: list[dict] = []
        resolver = dns.resolver.Resolver(configure=True)
        nameservers = [
            item.strip()
            for item in self.env.get("DNS_NAMESERVERS", "").split(",")
            if item.strip()
        ]
        if nameservers:
            if len(nameservers) > 8:
                self._errors.append("too_many_resolvers")
                return observations
            try:
                resolver.nameservers = [
                    str(ipaddress.ip_address(item)) for item in nameservers
                ]
            except ValueError:
                self._errors.append("invalid_resolver_address")
                return observations
        try:
            resolver_timeout = float(
                self.env.get("DNS_SECURITY_RESOLVER_TIMEOUT_SECONDS", "3")
            )
        except ValueError:
            resolver_timeout = 3.0
        resolver.timeout = min(5.0, max(0.5, resolver_timeout))
        resolver.lifetime = resolver.timeout
        record_types = ["A", "AAAA", "CNAME"]
        extended = self.env.get("DNS_SECURITY_RESOLVER_EXTENDED", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        if extended:
            record_types.extend(["NS", "MX", "CAA", "TXT"])
        for domain in domains:
            targets = [(domain, record_type) for record_type in record_types]
            if extended:
                # Mail authorization lives in TXT: the domain's own record carries SPF,
                # and the policy for it is published at `_dmarc.<domain>` (F-08 in the
                # DNS & TLS audit). Both are stored as ordinary RRsets under the name
                # that holds them, so a change is the R4 event like any other record,
                # and `source_domain` keeps the row linked to the asset we were asked
                # to scan rather than to the underscore-prefixed name.
                targets.append((f"_dmarc.{domain}", "TXT"))
            for name, record_type in targets:
                try:
                    answer = await asyncio.to_thread(
                        resolver.resolve, name, record_type, raise_on_no_answer=False
                    )
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                    continue
                except (dns.exception.Timeout, dns.resolver.NoNameservers, OSError):
                    self._errors.append("resolver_error")
                    continue
                ttl = int(getattr(answer.rrset, "ttl", 0) or 0) if answer.rrset else 0
                expiry = (
                    datetime.fromtimestamp(
                        time.time() + max(0, min(ttl, 31_536_000)), timezone.utc
                    ).isoformat()
                    if ttl
                    else None
                )
                # The storage identity is subject+record_type: submit one whole
                # RRset, not individual members that overwrite each other.
                values = sorted(
                    {_text(str(record), 255) for record in list(answer)[:20]}
                )
                if values:
                    observations.append(
                        {
                            "observation_type": "dns_record",
                            "subject": name,
                            "record_type": record_type,
                            "value": "; ".join(values)[:1000],
                            "expires_at": expiry,
                            "metadata": {
                                "ttl": ttl,
                                "record_values": values,
                                "source_domain": domain,
                            },
                        }
                    )
                    if len(answer) > 20:
                        self._errors.append("rrset_truncated")
                    if len(observations) >= MAX_OBSERVATIONS:
                        self._errors.append("observation_limit_reached")
                        return observations
        return observations


class TLSProbeConnector(DNSConnector):
    """The certificate a monitored host serves right now, from a real handshake.

    CT is a statement about issuance; this is the statement about deployment. It
    feeds the same expiry monitor as a third control kind, so the 30/14/7/3/1/0
    reminders follow the certificate that is actually served.
    """

    SOURCE, NAME, JOB_TYPE = "tlsprobe", "dns-tlsprobe", "dns.tlsprobe"

    async def collect(self, work, domains):
        return await self._run_tlsprobe(domains)

    async def _run_tlsprobe(self, domains: list[str]) -> list[dict]:
        ports, port_errors = parse_tls_ports(self.env.get("DNS_SECURITY_TLS_PORTS"))
        self._errors.extend(port_errors)
        if not ports:
            return []
        path, path_errors = parse_tls_path(self.env.get("DNS_SECURITY_TLS_PATH"))
        self._errors.extend(path_errors)
        budget = _env_int(
            self.env,
            "DNS_SECURITY_TLS_MAX_PROBES",
            DEFAULT_TLS_MAX_PROBES,
            1,
            MAX_TLS_MAX_PROBES,
        )
        version = await curl_version()
        if not version_is_sufficient(version):
            # Only curl 7.88 and newer can hand over the chain this design reads.
            # A worker on an older build must say so instead of reporting hosts as
            # certificate-less.
            self._errors.append("curl_certs_unsupported")
            return []
        now = datetime.now(timezone.utc)
        observations: list[dict] = []
        plan: list[tuple[str, str, int]] = []
        for domain in domains:
            addresses = await asyncio.to_thread(resolve_public_ips, domain)
            if not addresses:
                # A private, loopback or unresolvable name is not a service this
                # worker may touch; recording that is better than a silent skip an
                # operator would read as "checked and clean".
                for port in ports:
                    observations.append(
                        self._tls_control(
                            domain,
                            port,
                            check_state="skipped_no_public_address",
                            checked_at=now,
                            metadata={"curl_version": version},
                        )
                    )
                continue
            for port in ports:
                for address in addresses:
                    plan.append((domain, address, port))
        if len(plan) > budget:
            self._errors.append("probe_budget_reached")
            plan = plan[:budget]
        semaphore = asyncio.Semaphore(TLS_PROBE_CONCURRENCY)

        async def probe(host: str, address: str, port: int) -> dict:
            async with semaphore:
                try:
                    code, stdout, _stderr = await run_curl(
                        build_argv(host, address, port, path)
                    )
                except (OSError, NotImplementedError):
                    return {
                        "host": host,
                        "address": address,
                        "port": port,
                        "exit": None,
                        "verify_result": None,
                        "num_certs": None,
                        "tls_version": None,
                        "facts": [],
                        "verification": "curl_unavailable",
                    }
                parsed = parse_curl_output(stdout)
                facts = read_chain(parsed["chain"])
                exit_code = parsed["exit"] if parsed["exit"] is not None else code
                state, verification = classify_tls_probe(
                    exit_code=exit_code,
                    verify_result=parsed["verify_result"],
                    facts=facts[0] if facts else None,
                    host=host,
                    now=now,
                )
                return {
                    "host": host,
                    "address": address,
                    "port": port,
                    "exit": exit_code,
                    "verify_result": parsed["verify_result"],
                    "num_certs": parsed["num_certs"],
                    "tls_version": parsed["tls_version"],
                    "facts": facts,
                    "state": state,
                    "verification": verification,
                }

        for result in await asyncio.gather(*(probe(*item) for item in plan)):
            facts = result["facts"]
            state = result.get("state", "failed")
            leaf = facts[0] if facts else None
            if state != "verified":
                self._errors.append(f"tls_{result['verification']}")
            observations.append(
                self._tls_control(
                    result["host"],
                    result["port"],
                    check_state=state,
                    checked_at=now,
                    leaf=leaf,
                    expires_at=leaf["not_after"] if leaf else None,
                    metadata={
                        "probe_ip": result["address"],
                        "tls_version": result["tls_version"],
                        "verify_result": result["verify_result"],
                        "curl_exit": result["exit"],
                        "num_certs": result["num_certs"],
                        "curl_version": version,
                        "verification": result["verification"],
                    },
                )
            )
            if leaf is not None:
                observations.append(
                    self._tls_evidence(
                        result["host"],
                        result["address"],
                        result["port"],
                        leaf,
                        facts,
                        result["verification"],
                    )
                )
        return observations

    @staticmethod
    def _tls_control(
        host: str,
        port: int,
        *,
        check_state: str,
        checked_at: datetime,
        metadata: dict,
        leaf: dict | None = None,
        expires_at: str | None = None,
    ) -> dict:
        """One mutable control row per (host, port): the current answer for this host.

        The port is part of the record type because the subject alone cannot tell a
        web interface from a management port, and the storage identity is
        (source, subject, record type) for everything that is a current fact.
        """
        return {
            "observation_type": "tls_probe",
            "subject": host,
            "record_type": "TLS" if port == 443 else f"TLS:{port}",
            "expires_at": expires_at,
            "status": "current" if check_state == "verified" else "unknown",
            "metadata": {
                "check_state": check_state,
                "checked_at": checked_at.isoformat(),
                "port": port,
                "source_domain": host,
                "lookup": "active_probe",
                "evidence": "active_tls_probe",
                # The served certificate's identity and start date sit on the control row
                # as well: the expiry cycle is keyed by them, so a renewal has to be
                # visible without reading the evidence rows.
                **(
                    {
                        "certificate_id": leaf["fingerprint_sha256"],
                        "not_before": leaf["not_before"],
                    }
                    if leaf
                    else {}
                ),
                **metadata,
            },
        }

    @staticmethod
    def _tls_evidence(
        host: str,
        address: str,
        port: int,
        leaf: dict,
        chain: list[dict],
        verification: str,
    ) -> dict:
        """The served certificate as its own row, keyed by fingerprint.

        `metadata.id` is what the storage identity uses, so the same certificate seen
        on two hosts stays one identity with two sightings - which is the shape the
        stolen-certificate work needs, and a chain never collapses into one row.
        """
        return {
            "observation_type": "tls_certificate",
            "subject": host,
            "value": host,
            "expires_at": leaf["not_after"],
            "status": "current" if verification == "verified" else "unknown",
            "metadata": {
                "id": leaf["fingerprint_sha256"],
                "fingerprint_sha256": leaf["fingerprint_sha256"],
                "fingerprint_sha1": leaf["fingerprint_sha1"],
                "spki_sha256": leaf["spki_sha256"],
                "serial_hex": leaf["serial_hex"],
                "not_before": leaf["not_before"],
                "san_dns": leaf["san_dns"],
                "chain_fingerprints": [item["fingerprint_sha256"] for item in chain],
                "probe_ip": address,
                "port": port,
                "verification": verification,
                "evidence": "active_tls_probe",
                "source_domain": host,
                "lookup": "active_probe",
            },
        }
