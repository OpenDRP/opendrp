import { afterEach, describe, expect, it } from "vitest";
import type { AxiosResponse, InternalAxiosRequestConfig } from "axios";
import { api } from "@/lib/api";
import { useAuthStore } from "@/store/auth";
import type { User } from "@/types/api";

const user: User = {id:"one",email:"one@example.invalid",role:"viewer",is_active:true,rate_limit_minutes:0,created_at:"2026-01-01",updated_at:"2026-01-01"};
const original=api.defaults.adapter;
function login(id:string){
  useAuthStore.getState().setSession({user:{...user,id},access_token:id,token_type:"bearer",expires_in:300});
}
afterEach(()=>{api.defaults.adapter=original;useAuthStore.getState().clearAuth();});
describe("session context boundary",()=>{
  it("rejects an old successful response after another sign-in",async()=>{
    login("one");
    let release!:()=>void;
    let started!:()=>void;
    const ready=new Promise<void>(r=>{started=r;});
    api.defaults.adapter=(config:InternalAxiosRequestConfig)=>new Promise<AxiosResponse>(resolve=>{
      release=()=>resolve({status:200,statusText:"OK",headers:{},config,data:["old"]});
      started();
    });
    const request=api.get("/assets");
    await ready;
    login("two");
    release();
    await expect(request).rejects.toMatchObject({code:"ERR_CANCELED"});
    expect(useAuthStore.getState().user?.id).toBe("two");
  });
  it("ignores an old unauthorized response instead of refreshing the replacement session",async()=>{
    login("one");
    let rejectOld!:()=>void;
    let started!:()=>void;
    const ready=new Promise<void>(r=>{started=r;});
    let requests=0;
    api.defaults.adapter=(config:InternalAxiosRequestConfig)=>new Promise((_resolve,reject)=>{
      requests++;
      rejectOld=()=>reject({config,response:{status:401,data:{detail:"expired"}}});
      started();
    });
    const request=api.get("/assets");
    await ready;
    login("two");
    rejectOld();
    await expect(request).rejects.toMatchObject({code:"ERR_CANCELED"});
    expect(requests).toBe(1);
    expect(useAuthStore.getState().user?.id).toBe("two");
  });
});
