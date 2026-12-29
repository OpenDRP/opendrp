import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { oidcReauthHttp, type OidcProofOperation } from "@/lib/accessHttp";
import { useAuthStore } from "@/store/auth";
import { accessMessage, useAccessOperation } from "./AccessContext";
import type { LocalReceipt } from "@/types/access";

const marker = "opendrp-enterprise-oidc-state";
const callbackType = "opendrp:enterprise-oidc-callback";

/** UX only: the server independently establishes the actual family method. */
export function isOidcSession(token: string | null): boolean {
  try {
    if (!token) return false;
    const part = token.split(".")[1].replaceAll("-", "+").replaceAll("_", "/");
    return JSON.parse(atob(part)).method === "oidc";
  } catch { return false; }
}

/** Called only by the isolated entry, before session hydration. */
export function relayClosedOidcCallback(): boolean {
  let expected: string | null;
  try { expected = window.sessionStorage.getItem(marker); }
  catch { return false; }
  if (!expected) return false;
  window.sessionStorage.removeItem(marker);
  const params = new URLSearchParams(window.location.search);
  const state = params.get("state"), code = params.get("code");
  const valid = state === expected && !!code;
  window.history.replaceState(null, "", window.location.pathname);
  if (window.opener) window.opener.postMessage({
    type: callbackType, state: expected, code: valid ? code : null,
  }, window.location.origin);
  window.close();
  return true;
}

type Ticket = {enrollment:string;secret:string;otpauth_uri:string;expires_at:string};
type Callback = {state:string;code:string};

export function OidcContinuation({operation, command, proceed, cancel}: {
  operation: OidcProofOperation; command: unknown; proceed?: (receipt:string)=>void; cancel:()=>void;
}) {
  const localFactor = useAuthStore(s=>!!s.user?.totp_enabled_at);
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  const [callback,setCallback] = useState<Callback>();
  const [code,setCode] = useState("");
  const [receipt,setReceipt] = useState<LocalReceipt>();
  const [ticket,setTicket] = useState<Ticket>();
  const [codes,setCodes] = useState<string[]>();
  const popup = useRef<Window|null>(null);
  const expected = useRef<string>();
  const start = useAccessOperation();

  useEffect(()=>{
    const receive = (event:MessageEvent) => {
      if(event.origin!==window.location.origin || event.source!==popup.current
          || event.data?.type!==callbackType || event.data?.state!==expected.current)return;
      const state=expected.current;
      expected.current=undefined;
      popup.current?.close();popup.current=null;
      if(state && typeof event.data.code==="string" && event.data.code)
        setCallback({state,code:event.data.code});
      else setError("The identity provider did not complete the confirmation.");
      setBusy(false);
    };
    window.addEventListener("message",receive);
    return ()=>{window.removeEventListener("message",receive);popup.current?.close();};
  },[]);

  async function begin(){
    const opened=window.open("about:blank","_blank","popup,width=620,height=760");
    if(!opened){setError("Allow the identity confirmation window and try again.");return;}
    popup.current?.close();popup.current=opened;
    const c=start();setBusy(true);setError("");setCallback(undefined);setReceipt(undefined);setTicket(undefined);
    try{
      const result=await oidcReauthHttp.start(operation,command,c.signal);
      if(c.signal.aborted){opened.close();return;}
      expected.current=result.state;
      opened.sessionStorage.setItem(marker,result.state);
      opened.location.replace(result.authorization_url);
    }catch(e){
      opened.close();popup.current=null;expected.current=undefined;
      if(!c.signal.aborted){setError(accessMessage(e));setBusy(false);}
    }
  }

  async function complete(){
    if(!callback)return;
    const value=callback, factor=code;
    setCallback(undefined);setCode("");setBusy(true);setError("");
    const c=start();
    try{
      const result=await oidcReauthHttp.complete(value.state,value.code,localFactor?factor:undefined,c.signal);
      if(c.signal.aborted)return;
      if("receipt" in result)setReceipt(result);
      else setTicket(result);
    }catch(e){if(!c.signal.aborted)setError(accessMessage(e));}
    finally{if(!c.signal.aborted)setBusy(false);}
  }

  async function enroll(){
    if(!ticket)return;
    const value=ticket.enrollment, factor=code;
    setTicket(undefined);setCode("");setBusy(true);setError("");
    const c=start();
    try{
      const result=await oidcReauthHttp.enroll(value,factor,c.signal);
      if(!c.signal.aborted)setCodes(result.recovery_codes);
    }catch(e){if(!c.signal.aborted)setError(accessMessage(e));}
    finally{if(!c.signal.aborted)setBusy(false);}
  }

  function useReceipt(){
    if(!receipt || !Number.isFinite(Date.parse(receipt.expires_at)) || Date.parse(receipt.expires_at)<=Date.now()){
      setReceipt(undefined);setError("Confirmation expired. Verify your identity again.");return;
    }
    const value=receipt.receipt;setReceipt(undefined);proceed?.(value);
  }

  return <section className="rounded-md border p-3 space-y-3" aria-label="Confirm your SSO identity">
    <h3 className="font-semibold">Confirm your SSO identity</h3>
    {error&&<p role="alert">{error}</p>}
    {codes ? <div className="space-y-2">
      <p>Save these recovery codes before signing in again.</p>
      <ul className="font-mono">{codes.map(value=><li key={value}>{value}</li>)}</ul>
      <Button onClick={()=>{setCodes(undefined);useAuthStore.getState().clearAuth();window.location.replace("/login");}}>Sign in again</Button>
    </div> : ticket ? <div className="space-y-2">
      <p>Enter this key in your authenticator app.</p>
      <code className="break-all">{ticket.secret}</code>
      <label className="block">Authenticator code<input value={code} onChange={e=>setCode(e.target.value)}
        autoComplete="one-time-code" inputMode="numeric" maxLength={6} className="block border rounded px-2 py-1"/></label>
      <Button disabled={busy||code.length!==6} onClick={()=>void enroll()}>Enable authenticator</Button>
    </div> : receipt ? <Button onClick={useReceipt}>Continue reviewed operation</Button> : callback ? <div className="space-y-2">
      {localFactor&&<label className="block">Authenticator code<input value={code} onChange={e=>setCode(e.target.value)}
        autoComplete="one-time-code" inputMode="numeric" maxLength={6} className="block border rounded px-2 py-1"/></label>}
      <Button disabled={busy||(localFactor&&code.length!==6)} onClick={()=>void complete()}>Confirm identity</Button>
    </div> : <Button disabled={busy} onClick={()=>void begin()}>{busy?"Waiting for identity provider…":"Verify with SSO"}</Button>}
    {!codes&&<Button variant="outline" onClick={()=>{popup.current?.close();cancel();}}>Cancel</Button>}
  </section>;
}

export function OidcEnrollment(){
  const [open,setOpen]=useState(false);
  return open?<OidcContinuation operation="enroll" command={{}} cancel={()=>setOpen(false)}/>:
    <Button onClick={()=>setOpen(true)}>Set up authenticator with SSO</Button>;
}
