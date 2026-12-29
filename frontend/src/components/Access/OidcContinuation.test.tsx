import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { isOidcSession, OidcContinuation, OidcEnrollment, relayClosedOidcCallback } from "./OidcContinuation";
import { oidcReauthHttp } from "@/lib/accessHttp";
import { useAuthStore } from "@/store/auth";

vi.mock("@/lib/accessHttp", ()=>({
  oidcReauthHttp:{start:vi.fn(),complete:vi.fn(),enroll:vi.fn()},
}));

function popup(){
  const value={close:vi.fn(),sessionStorage:{setItem:vi.fn()},location:{replace:vi.fn()}};
  vi.spyOn(window,"open").mockReturnValue(value as unknown as Window);
  return value;
}
function respond(source: unknown, state: string, code: string|null, origin=window.location.origin){
  const event=new MessageEvent("message",{origin,data:{type:"opendrp:enterprise-oidc-callback",state,code}});
  Object.defineProperty(event,"source",{value:source});
  fireEvent(window,event);
}

describe("closed OIDC continuation",()=>{
  beforeEach(()=>{
    vi.resetAllMocks();
    useAuthStore.setState({user:null,token:null});
    vi.mocked(oidcReauthHttp.start).mockResolvedValue({authorization_url:"https://identity.example.invalid/authorize",state:"state"});
    vi.mocked(oidcReauthHttp.complete).mockResolvedValue({receipt:"proof",expires_at:new Date(Date.now()+60000).toISOString()});
  });
  afterEach(()=>vi.restoreAllMocks());

  it("selects the SSO UI from a token claim only for presentation",()=>{
    expect(isOidcSession(null)).toBe(false);
    expect(isOidcSession("not-a-token")).toBe(false);
    expect(isOidcSession("e."+btoa(JSON.stringify({method:"password"}))+".s")).toBe(false);
    expect(isOidcSession("e."+btoa(JSON.stringify({method:"oidc"}))+".s")).toBe(true);
  });

  it("relays a matching callback only to its same-origin opener and removes the code from the URL",()=>{
    const postMessage=vi.fn();
    const prior=Object.getOwnPropertyDescriptor(window,"opener");
    Object.defineProperty(window,"opener",{configurable:true,value:{postMessage}});
    vi.spyOn(window,"close").mockImplementation(()=>{});
    try{
      expect(relayClosedOidcCallback()).toBe(false);
      window.sessionStorage.setItem("opendrp-enterprise-oidc-state","expected");
      window.history.replaceState(null,"","/login?code=synthetic&state=expected");
      expect(relayClosedOidcCallback()).toBe(true);
      expect(postMessage).toHaveBeenCalledWith({type:"opendrp:enterprise-oidc-callback",state:"expected",code:"synthetic"},window.location.origin);
      expect(window.location.search).toBe("");
      expect(window.sessionStorage.getItem("opendrp-enterprise-oidc-state")).toBeNull();
      window.sessionStorage.setItem("opendrp-enterprise-oidc-state","other");
      window.history.replaceState(null,"","/login?code=wrong&state=expected");
      expect(relayClosedOidcCallback()).toBe(true);
      expect(postMessage).toHaveBeenLastCalledWith({type:"opendrp:enterprise-oidc-callback",state:"other",code:null},window.location.origin);
    }finally{
      if(prior)Object.defineProperty(window,"opener",prior);
      else Reflect.deleteProperty(window,"opener");
      window.history.replaceState(null,"","/");
    }
  });

  it("checks origin, window and state, and continues only after explicit confirmation",async()=>{
    const dialog=popup(), user=userEvent.setup(), proceed=vi.fn();
    render(<OidcContinuation operation="export" command={{dataset:"assets"}} proceed={proceed} cancel={vi.fn()}/>);
    await user.click(screen.getByRole("button",{name:"Verify with SSO"}));
    await waitFor(()=>expect(dialog.location.replace).toHaveBeenCalledWith("https://identity.example.invalid/authorize"));
    expect(dialog.sessionStorage.setItem).toHaveBeenCalledWith("opendrp-enterprise-oidc-state","state");
    respond(dialog,"state","code","https://wrong.example.invalid");
    respond({}, "state","code");
    respond(dialog,"different","code");
    expect(screen.queryByRole("button",{name:"Confirm identity"})).not.toBeInTheDocument();
    respond(dialog,"state","code");
    await user.click(await screen.findByRole("button",{name:"Confirm identity"}));
    expect(oidcReauthHttp.complete).toHaveBeenCalledWith("state","code",undefined,expect.any(AbortSignal));
    expect(proceed).not.toHaveBeenCalled();
    await user.click(await screen.findByRole("button",{name:"Continue reviewed operation"}));
    expect(proceed).toHaveBeenCalledWith("proof");
  });

  it("rejects expired receipts and does not automatically repeat a refused operation",async()=>{
    const dialog=popup(), user=userEvent.setup(), proceed=vi.fn();
    vi.mocked(oidcReauthHttp.complete).mockResolvedValue({receipt:"proof",expires_at:new Date(Date.now()-60000).toISOString()});
    render(<OidcContinuation operation="export" command={{dataset:"assets"}} proceed={proceed} cancel={vi.fn()}/>);
    await user.click(screen.getByRole("button",{name:"Verify with SSO"}));
    await waitFor(()=>expect(dialog.location.replace).toHaveBeenCalled());
    respond(dialog,"state","code");
    await user.click(await screen.findByRole("button",{name:"Confirm identity"}));
    await user.click(await screen.findByRole("button",{name:"Continue reviewed operation"}));
    expect(await screen.findByRole("alert")).toHaveTextContent("Confirmation expired");
    expect(proceed).not.toHaveBeenCalled();
  });

  it("keeps a denied IdP response out of confirmation and closes the popup on cancel",async()=>{
    const dialog=popup(), user=userEvent.setup(), cancel=vi.fn();
    render(<OidcContinuation operation="export" command={{}} proceed={vi.fn()} cancel={cancel}/>);
    await user.click(screen.getByRole("button",{name:"Verify with SSO"}));
    await waitFor(()=>expect(dialog.location.replace).toHaveBeenCalled());
    respond(dialog,"state",null);
    expect(await screen.findByRole("alert")).toHaveTextContent("did not complete");
    expect(oidcReauthHttp.complete).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button",{name:"Cancel"}));
    expect(cancel).toHaveBeenCalledTimes(1);
  });

  it("reports a blocked popup without making a server request",async()=>{
    vi.spyOn(window,"open").mockReturnValue(null);
    const user=userEvent.setup();
    render(<OidcContinuation operation="export" command={{}} proceed={vi.fn()} cancel={vi.fn()}/>);
    await user.click(screen.getByRole("button",{name:"Verify with SSO"}));
    expect(screen.getByRole("alert")).toHaveTextContent("Allow the identity confirmation window");
    expect(oidcReauthHttp.start).not.toHaveBeenCalled();
  });

  it("shows a newly verified enrollment key and requires a code before activation",async()=>{
    const dialog=popup(), user=userEvent.setup();
    vi.mocked(oidcReauthHttp.complete).mockResolvedValue({enrollment:"ticket",secret:"SYNTHETICKEY",otpauth_uri:"otpauth://totp/synthetic",expires_at:new Date(Date.now()+60000).toISOString()});
    vi.mocked(oidcReauthHttp.enroll).mockResolvedValue({recovery_codes:["synthetic-recovery"],sign_in_required:true});
    render(<OidcEnrollment/>);
    await user.click(screen.getByRole("button",{name:"Set up authenticator with SSO"}));
    await user.click(screen.getByRole("button",{name:"Verify with SSO"}));
    await waitFor(()=>expect(dialog.location.replace).toHaveBeenCalled());
    respond(dialog,"state","code");
    await user.click(await screen.findByRole("button",{name:"Confirm identity"}));
    expect(await screen.findByText("SYNTHETICKEY")).toBeInTheDocument();
    const enable=screen.getByRole("button",{name:"Enable authenticator"});
    expect(enable).toBeDisabled();
    await user.type(screen.getByLabelText("Authenticator code"),"123456");
    await user.click(enable);
    expect(oidcReauthHttp.enroll).toHaveBeenCalledWith("ticket","123456",expect.any(AbortSignal));
    expect(await screen.findByText("synthetic-recovery")).toBeInTheDocument();
    expect(screen.getByRole("button",{name:"Sign in again"})).toBeInTheDocument();
  });
});
