import {describe,expect,it,vi} from "vitest";
import {act,render,screen} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import {ProvisioningPanel} from "./ProvisioningPanel";

const {list,preview,apply}=vi.hoisted(()=>({list:vi.fn(),preview:vi.fn(),apply:vi.fn()}));
vi.mock("@/lib/accessHttp",()=>({provisioningHttp:{list,preview,apply}}));
vi.mock("./ConfirmationPrompt",()=>({AdministrativePrompt:({proceed}:{proceed:(receipt:string)=>void})=>
  <button onClick={()=>proceed("synthetic")}>Complete review</button>}));
const source={id:"source",name:"Directory",state:"active"};
const data={revision:4,sources:[source],available:true};

describe("Private provisioning controls",()=>{
  it("requires review and discards the one-time credential on pagehide",async()=>{
    const user=userEvent.setup();
    list.mockResolvedValue(data);
    preview.mockResolvedValue({preview_digest:"synthetic",deadline:350,scope:"Directory",affected:1});
    apply.mockResolvedValue({source:"source",revision:5,secret:"one-time-value"});
    render(<ProvisioningPanel refresh={vi.fn()}/>);
    await user.tab();await user.keyboard("{Enter}");
    await user.selectOptions(await screen.findByLabelText("Directory source"),"source");
    await user.click(await screen.findByRole("button",{name:"Preview impact"}));
    expect(preview).toHaveBeenCalled();
    expect(apply).not.toHaveBeenCalled();
    await user.click(await screen.findByText("Complete review"));
    expect(await screen.findByText("one-time-value")).toBeVisible();
    act(()=>window.dispatchEvent(new Event("pagehide")));
    expect(screen.queryByText("one-time-value")).toBeNull();
  });
  it("allows only protective operations without a subscription",async()=>{
    const user=userEvent.setup();
    list.mockResolvedValue({...data,available:false});
    render(<ProvisioningPanel refresh={vi.fn()}/>);
    await user.click(screen.getByText("SCIM provisioning"));
    await user.selectOptions(await screen.findByLabelText("Directory source"),"source");
    expect(await screen.findByText("Revoke credential")).toBeInTheDocument();
    expect(screen.queryByText("Issue credential")).toBeNull();
  });
});
