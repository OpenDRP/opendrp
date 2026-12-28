import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { IdentityPanel } from "./IdentityPanel";

const { list, preview, apply } = vi.hoisted(()=>({list:vi.fn(),preview:vi.fn(),apply:vi.fn()}));
vi.mock("@/lib/accessHttp",()=>({identityHttp:{list,preview,apply}}));

const revision=4;
const account={id:"account",label:"Example employee"};
const group={id:"group",label:"Example group"};

describe("External identity administration",()=>{
  beforeEach(()=>{
    list.mockReset();preview.mockReset();apply.mockReset();
    list.mockResolvedValue({revision,installation:"installation",provider_configured:true,provider_suspended:false,
      links:[{id:"link",user_id:account.id,issuer:"https://idp.example",state:"approved",version:1}],
      mappings:[{id:"map",group_id:group.id,external_group:"External",enabled:true,version:1}],
      sources:[{id:"source",user_id:account.id,mapping_id:"map",state:"active",
        valid_until:"2026-12-28T12:00:00Z",version:1}]});
    preview.mockResolvedValue({revision,operation:"revoke_link",target_id:"link",preview_digest:"digest",affected:{}});
    apply.mockResolvedValue({revision:revision+1,target_id:"link"});
  });

  it("requires a current preview before applying a targeted identity revocation",async()=>{
    const events=userEvent.setup();
    const refresh=vi.fn();
    render(<IdentityPanel revision={revision} users={[account]} groups={[group]} entitled refresh={refresh}/>);
    await events.click(screen.getByRole("button",{name:"External identity"}));
    await events.click(await screen.findByRole("button",{name:"Preview revocation"}));
    expect(preview).toHaveBeenCalledWith(revision,{kind:"revoke_link",id:"link"},expect.any(AbortSignal));
    expect(apply).not.toHaveBeenCalled();
    expect(await screen.findByRole("heading",{name:"Review identity change"})).toHaveFocus();
    await events.click(screen.getByRole("button",{name:"Cancel"}));
    expect(apply).not.toHaveBeenCalled();
    await events.click(screen.getByRole("button",{name:"Preview revocation"}));
    await events.click(await screen.findByRole("button",{name:"Confirm change"}));
    await waitFor(()=>expect(refresh).toHaveBeenCalled());
    expect(apply).toHaveBeenCalledWith(revision,{kind:"revoke_link",id:"link"},"digest",expect.any(AbortSignal));
  });

  it("keeps reductions available without a commercial entitlement",async()=>{
    const events=userEvent.setup();
    render(<IdentityPanel revision={revision} users={[account]} groups={[group]} entitled={false} refresh={()=>{}}/>);
    await events.click(screen.getByRole("button",{name:"External identity"}));
    expect(await screen.findByRole("button",{name:"Preview retirement"})).toBeEnabled();
    expect(screen.queryByRole("button",{name:"Preview mapping"})).not.toBeInTheDocument();
    await events.click(screen.getByRole("button",{name:"Preview provider suspension"}));
    expect(preview).toHaveBeenCalledWith(revision,{kind:"suspend_provider",id:"installation"},expect.any(AbortSignal));
  });
});
