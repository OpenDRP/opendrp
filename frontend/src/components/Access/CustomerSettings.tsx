import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { Control } from "./customerClient";

const fields = {
  open_period: [],
  publish_package: ["package", "reaction", "result", "highReaction", "highResult"],
  set_priority: ["ref", "priority"],
  set_contact: ["contact"],
  record_mandate: ["category", "ref", "digest", "until"],
  invite: ["email"],
  admit: ["ref", "category", "until"],
  revoke: ["ref"],
  assign_coordinator: ["ref", "recipient"],
  publish_card: ["category", "ref", "right", "recipient", "until"],
  publish_theme: ["name", "palette", "slot", "right", "logo"],
  withdraw: ["ref"],
  end_period: [],
  reconcile: ["ref"],
};
type Operation = keyof typeof fields;

const labels: Record<string,string> = {
  highReaction:"High priority response (seconds)", highResult:"High priority result (seconds)",
  right:"Mandate reference", ref:"Local record or evidence reference", recipient:"Member reference",
  result:"Result target (seconds)", reaction:"Response target (seconds)", until:"Valid until (UTC)",
  digest:"Approved SHA-256 digest", email:"New employee email", name:"Approved name",
};
export function CustomerSettings({control, preview, isolate}: {
  control:Control; preview:(fields:Record<string,unknown>)=>void; isolate:()=>void;
}) {
  const [op,choose] = useState<Operation>(control.period ? "publish_package" : "open_period");
  const [error, setError] = useState("");
  const options:Record<string,string[]> = {
    priority:["normal","high"], package:["monitoring","support"], contact:["coordinator","local_desk"], palette:["ocean","forest"],
    slot:["brand","client"],category:op==="admit"?["member","coordinator"]:op==="publish_card"?
      ["asset","finding","case","report"]:["service","source","report","brand"],
  };
  async function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const cmd:Record<string,unknown> = {key:crypto.randomUUID(), op, version:control.version};
    for(const field of fields[op]) {
      const value = data.get(field);
      if (value instanceof File) {
        if (value.size>524288 || value.type !== "image/png") {
          setError("Choose an approved PNG up to 512 KiB."); return;
        }
        const bytes = new Uint8Array(await value.arrayBuffer());
        cmd.logo = btoa(Array.from(bytes, b=>String.fromCharCode(b)).join(""));
      } else if(value) cmd[field] = field==="until" ? new Date(value+"Z").toISOString() :
        ["reaction","result","highReaction","highResult"].includes(field) ? Number(value) : value;
    }
    preview(cmd);
  }
  return <section className="space-y-4">
    <h2 className="text-xl font-semibold">Local administration</h2>
    <p>Revision {control.version} · {control.frozen ? "Isolated" : control.period ? "Period open" : "Not configured"}</p>
    {!!control.overdueUnassigned && <p role="alert">
      Overdue requests needing a local coordinator · {control.overdueUnassigned}
    </p>}
    <details><summary>Members and request routing</summary>
      {[...control.members,...control.routing].map(row=><p className="break-all" key={row.ref}>{row.kind || row.status} · {row.ref}</p>)}
    </details>
    <form onSubmit={prepare} className="grid max-w-xl gap-4">
      <label>Operation<select className="block w-full border rounded-md bg-background p-2" value={op}
        onChange={e=>{choose(e.target.value as Operation); setError("");}}>
        {Object.keys(fields).filter(k=>!!control.period !== (k==="open_period")).map(k=>
          <option key={k} value={k}>{k.replaceAll("_"," ")}</option>)}</select></label>
      {op==="publish_package" && <p>Targets are optional. A high priority target must be no longer than its normal target.</p>}
      {op==="set_priority" && <p>Changing priority can only shorten outstanding targets from the original package.</p>}
      <fieldset key={op} className="grid gap-3">
        {fields[op].map(field=><label key={field}>{labels[field] ?? field}
          {options[field]?<select className="block w-full border rounded-md bg-background p-2" name={field}>
            {options[field].map(v=><option key={v} value={v}>{v}</option>)}</select>:
            <Input name={field} autoComplete="off" required={!["reaction","result","highReaction","highResult"].includes(field)}
              type={field==="logo"?"file":field==="until"?"datetime-local":field==="email"?"email":
                ["reaction","result","highReaction","highResult"].includes(field)?"number":"text"} accept={field==="logo"?"image/png":undefined}/>}
        </label>)}
      </fieldset>
      {error && <p role="alert">{error}</p>}
      <Button type="submit">Review change</Button>
    </form>
    {control.period && !control.frozen && <Button variant="destructive" onClick={isolate}>Isolate this workspace</Button>}
  </section>;
}
