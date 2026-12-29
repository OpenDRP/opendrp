import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "@/lib/api";
import { useAuthStore } from "@/store/auth";
import type { User } from "@/types/api";
import { accessHttp } from "@/lib/accessHttp";
import type { AccessClient } from "@/types/access";
import { AccessProvider } from "./AccessContext";
import { LegacyConfirmation, readChallenge } from "./LegacyConfirmation";

const original = api.defaults.adapter;
afterEach(() => {
  api.defaults.adapter = original;
  useAuthStore.getState().clearAuth();
});

describe("Global operation confirmation", () => {
  const command = {purpose: "export", operation: "GET /assets/export", challenge: "a".repeat(64)};
  const detail = {code: "reauthentication_required", ...command};
  it("only presents server challenges with a digest and explicit purpose", async () => {
    expect(await readChallenge({detail: {...detail, private: "ignore"}})).toEqual(command);
    expect(await readChallenge(JSON.stringify({detail}))).toEqual(command);
    expect(await readChallenge({detail: {...detail, challenge: "invalid"}})).toBeUndefined();
    expect(await readChallenge({detail: "reauthentication_required"})).toBeUndefined();
    expect(await readChallenge("Access denied")).toBeUndefined();
  });


  async function begin() {
    const user: User = {id:"synthetic", email:"user@example.invalid", role:"admin", is_active:true,
      rate_limit_minutes:0, created_at:"2026-01-01", updated_at:"2026-01-01"};
    useAuthStore.setState({user, token:"synthetic", isHydrated:true});
    const client: AccessClient = {
      ...accessHttp,
      profile: async () => ({subject:user.id, installation:"local", mode:"legacy", revision:1,
        administrator:true, license:"active", actions:[], assigned:false, scopes:[]}),
    };
    const adapter = vi.fn(async (config: import("axios").InternalAxiosRequestConfig) => {
      const local = config.url === "/access/reauth/global";
      if (!local && !config.headers.has("X-Reauthentication-Receipt"))
        throw {config, response: {status:403, data:{detail}}};
      return {config, headers:{}, status:200, statusText:"OK",
        data: local ? {receipt:"only-once", expires_at:new Date(Date.now()+60000).toISOString()} : "download"};
    });
    api.defaults.adapter = adapter;
    await act(async () => {
      render(<MemoryRouter><AccessProvider client={client}><LegacyConfirmation /></AccessProvider></MemoryRouter>);
    });
    const controller = new AbortController();
    const request = api.get("/assets/export", {signal:controller.signal}).then(r => r.data, e => e.name);
    expect(await screen.findByRole("dialog")).toBeVisible();
    return {adapter, controller, request};
  }

  it("waits for deliberate continuation after local proof and resends only the original operation", async () => {
    const {adapter, request} = await begin();
    expect(adapter).toHaveBeenCalledTimes(1);
    fireEvent.change(screen.getByLabelText("Local password"),{target:{value:"synthetic"}});
    fireEvent.change(screen.getByLabelText("Authenticator code"),{target:{value:"123456"}});
    fireEvent.click(screen.getByRole("button",{name:"Confirm identity"}));
    const proceed = await screen.findByRole("button",{name:"Continue reviewed operation"});
    expect(adapter).toHaveBeenCalledTimes(2);
    fireEvent.click(proceed);
    expect(await request).toBe("download");
    expect(adapter).toHaveBeenCalledTimes(3);
    expect(adapter.mock.calls[2][0].headers.get("X-Reauthentication-Receipt")).toBe("only-once");
  });

  it.each(["cancel", "abort", "sign-out", "escape"])("discards a pending request on %s",async reason => {
    const {adapter, controller, request} = await begin();
    act(() => {
      if (reason === "sign-out") useAuthStore.getState().clearAuth();
      else if (reason === "abort") controller.abort();
      else if (reason === "escape") fireEvent.keyDown(document,{key:"Escape"});
      else fireEvent.click(screen.getByRole("button",{name:"Cancel"}));
    });
    expect(await request).toBe("CanceledError");
    expect(adapter).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
