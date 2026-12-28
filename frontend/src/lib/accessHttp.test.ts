import { beforeEach, expect, it, vi } from "vitest";
import { api } from "./api";
import { accessHttp, delegationHttp } from "./accessHttp";

vi.mock("./api", () => ({ api: { get: vi.fn(), post: vi.fn(), delete: vi.fn() } }));
const id = "ce403274-f989-45a5-8540-2290eaba4c96";
const signal = new AbortController().signal;
const query = {dataset: "assets" as const, revision: 4};
beforeEach(() => vi.clearAllMocks());

it("binds submissions to the displayed revision and never supplies grants", async () => {
  vi.mocked(api.post).mockResolvedValue({data: id});
  const request = {group:id, recipients:[id], template:"standard" as const, sensitive:false};
  expect(await accessHttp.submit(request, signal, 4)).toBe(id);
  expect(api.post).toHaveBeenCalledWith("/access/reports?revision=4", request, {signal});
});

it("rejects unknown profile modes and malformed object paths", async () => {
  vi.mocked(api.get).mockResolvedValue({data:{mode:"unknown", revision:4}});
  await expect(accessHttp.profile(signal)).rejects.toThrow();
  await expect(accessHttp.detail(query, "..", signal)).rejects.toMatchObject({response:{status:404}});
  expect(api.post).not.toHaveBeenCalled();
});

it("requires the correct response type for both downloads", async () => {
  vi.mocked(api.get).mockResolvedValue({data:new Blob(["test"],{type:"text/html"})});
  await expect(accessHttp.download(id,signal)).rejects.toThrow();
  vi.mocked(api.post).mockResolvedValueOnce({data:"error",headers:{"content-type":"text/html"}})
    .mockResolvedValueOnce({data:"ok",headers:{"content-type":"text/csv; charset=utf-8"}});
  await expect(accessHttp.export(query,signal)).rejects.toThrow();
  expect(await accessHttp.export(query,signal)).toBe("ok");
});


it("keeps administrative and individual decision endpoints separate",async()=>{
  vi.mocked(api.get).mockResolvedValue({data:{revision:4,items:[],has_more:false}});
  vi.mocked(api.post).mockResolvedValue({data:{target_id:id,revision:5}});
  for(const path of ["me","issued","limits","history","candidates?limit_id="+id]){
    const page=await delegationHttp.list(path,50,signal);
    expect(page.revision).toBe(4);
    const target=path==="history"?"limits":path.split("?")[0];
    expect(api.get).toHaveBeenLastCalledWith("/access/delegation/"+target,{signal,params:{
      offset:50,...(path==="history"?{history:true}:{}),...(target==="candidates"?{limit_id:id}:{})
    }});
  }
  await expect(delegationHttp.list("candidates?limit_id=bad",0,signal)).rejects.toMatchObject({response:{status:404}});
  for(const local of [true,false]){
    const path="/access/delegation/"+(local?"limits":"grants");
    const body={target_id:id,revision:4};
    await delegationHttp.preview(local,body,signal);
    expect(api.post).toHaveBeenLastCalledWith(path+"/preview",body,{signal});
    await delegationHttp.apply(local,body,signal);
    expect(api.post).toHaveBeenLastCalledWith(path+"/apply",body,{signal});
  }
});
