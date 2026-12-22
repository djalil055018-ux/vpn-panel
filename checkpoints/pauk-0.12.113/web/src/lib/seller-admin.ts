import "server-only";
import {installationOrigin} from "@/lib/installation-origin";
import {requireSession} from "@/lib/auth";
import type {SellerShop,SellerPlan,SellerReport} from "@/lib/seller-types";
export async function sellerAdminRequest(profile:number|null,body?:object,status=false,page=0){
  const session=await requireSession();if(session.role!=="owner")throw new Error("Owner required");
  const origin=installationOrigin(process.env.CUSTOMER_COMMERCE_ORIGIN),key=process.env.PAUK_STORE_DIRECTORY_KEY;
  if(!origin||!key||key.length<32)throw new Error("Store service unavailable");
  if(profile!==null&&(!Number.isSafeInteger(profile)||profile<=0))throw new Error("Invalid store");
  const path=`/api/internal/pauk/seller-admin${profile===null?"":`/${profile}`}${status?"/status":""}`;
  const url=new URL(path,origin);if(!body)url.searchParams.set("page",String(page));
  const response=await fetch(url,{method:body?"POST":"GET",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(12000),
    headers:{"X-Pauk-Store-Directory-Key":key,"Content-Type":"application/json"},body:body?JSON.stringify({...body,owner_account_id:session.accountID}):undefined});
  if(!response.ok){if([409,422].includes(response.status))throw new Error(String((await response.json()).detail||"Проверьте данные"));throw new Error("Сервис магазинов временно недоступен");}
  return response.json() as Promise<{shop:SellerShop;plans:SellerPlan[];report:SellerReport}>;
}

async function ownerCall(path:string,method="GET",body?:object){
  const session=await requireSession();if(session.role!=="owner")throw new Error("Owner required");
  const origin=installationOrigin(process.env.CUSTOMER_COMMERCE_ORIGIN),key=process.env.PAUK_STORE_DIRECTORY_KEY;
  if(!origin||!key||key.length<32)throw new Error("Store service unavailable");
  return fetch(new URL(`/api/internal/pauk/seller-admin/${path}`,origin),{method,cache:"no-store",redirect:"error",signal:AbortSignal.timeout(12000),
    headers:{"X-Pauk-Store-Directory-Key":key,"Content-Type":"application/json"},body:body?JSON.stringify({...body,owner_account_id:session.accountID}):undefined});
}

export async function sellerAdminBySlug(slug:string):Promise<SellerShop|null>{
  if(!/^[A-Za-z0-9_-]{1,40}$/.test(slug))return null;
  const response=await ownerCall(`by-slug/${slug}`);
  if(response.status===404)return null;
  if(!response.ok)throw new Error("Store service unavailable");
  return (await response.json()).shop as SellerShop;
}

export async function archiveSellerShop(profile: number, body: {
  expected_name: string; expected_slug: string; expected_status: string; confirmation: string;
}) {
  if (!Number.isSafeInteger(profile) || profile < 1 || profile > 2147483647) throw new Error("Invalid store");
  const response = await ownerCall(`${profile}/archive`, "POST", body);
  if (response.status === 409) return false;
  if (!response.ok) throw new Error("Archive unavailable");
  const data = await response.json();
  if (data.id !== profile || data.status !== "ARCHIVED") throw new Error("Archive not confirmed");
  return true;
}

export async function ownerSellerPrice(profile:number,plan:number,body:{price_rub:number;price_stars:number;version:number}){
  if(![profile,plan].every(id=>Number.isSafeInteger(id)&&id>0&&id<=2147483647))throw new Error("Invalid store or plan");
  return ownerCall(`${profile}/plans/${plan}`,"PATCH",body);
}

export async function ownerSellerChannels(profile:number,body?:object){
  if(!Number.isSafeInteger(profile)||profile<=0||profile>2147483647)throw new Error("Invalid store");
  return ownerCall(`${profile}/channels`,body?"PATCH":"GET",body);
}
