import "server-only";
import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { createHash, randomBytes } from "node:crypto";
import { installationOrigin } from "@/lib/installation-origin";
import { authRetryAfter } from "@/lib/auth-budget";

const sessionCookie="__Host-pauk-seller", claimCookie="__Host-pauk-seller-claim";
const security={ "Cache-Control":"private, no-store", "Referrer-Policy":"no-referrer", "X-Content-Type-Options":"nosniff" };
const attempts=new Map<string,number[]>();
const tokenPattern=/^[A-Za-z0-9_-]{32,128}$/;

async function bounded(body: ReadableStream<Uint8Array>|null,max: number) {
  if(!body)return "";
  const reader=body.getReader();const chunks: Uint8Array[]=[];let bytes=0;
  try { while(true){const {done,value}=await reader.read();if(done)break;bytes+=value.length;if(bytes>max){await reader.cancel();throw new Error("size");}chunks.push(value);}return Buffer.concat(chunks).toString("utf8"); }
  finally{reader.releaseLock();}
}

function fail(error: string,status: number){return NextResponse.json({error},{status,headers:security});}

export async function sellerBridge(request: Request,parts: string[]) {
  const method=request.method,path=parts.join("/");
  if(!((method==="GET"&&/^(session|clients|plans|sales|channels)$/.test(path))||
      (method==="POST"&&/^(login\/(challenge|poll)|logout)$/.test(path))||
      (method==="PATCH"&&/^(channels|plans\/[1-9][0-9]{0,9})$/.test(path))))return fail("Страница не найдена",404);
  const origin=installationOrigin(process.env.CUSTOMER_COMMERCE_ORIGIN),publicOrigin=installationOrigin(process.env.VPN_PLATFORM_PUBLIC_URL);
  const key=process.env.PAUK_STORE_DIRECTORY_KEY;
  if(!origin||!publicOrigin||!key||key.length<32)return fail("Кабинет временно недоступен",503);
  if(method!=="GET"&&(request.headers.get("origin")!==publicOrigin||request.headers.get("x-pauk-seller")!=="1"))return fail("Обновите страницу перед действием",403);
  if(path==="login/challenge"){
    const wait=authRetryAfter("seller",request.headers);
    if(wait)return NextResponse.json({error:`Слишком много попыток входа. Повторите через ${wait} с.`},
      {status:429,headers:{...security,"Retry-After":String(wait)}});
  }
  const jar=await cookies();let token=jar.get(sessionCookie)?.value;
  if(token&&!tokenPattern.test(token))token=undefined;
  const client=createHash("sha256").update(request.headers.get("x-real-ip")||"anonymous").digest("hex");
  const rateKey=token?createHash("sha256").update(token).digest("hex"):client;
  const time=Date.now(),recent=(attempts.get(rateKey)||[]).filter(t=>t>time-60_000);
  if(recent.length>=60)return fail("Подождите минуту перед следующим запросом",429);
  recent.push(time);attempts.delete(rateKey);attempts.set(rateKey,recent);
  while(attempts.size>4096)attempts.delete(attempts.keys().next().value!);
  if(!token&&!path.startsWith("login/"))return fail("Войдите через Telegram продавца",401);
  let body: string|undefined,claim=jar.get(claimCookie)?.value;
  if(method!=="GET"){
    if(!request.headers.get("content-type")?.startsWith("application/json"))return fail("Нужен запрос JSON",415);
    try{body=await bounded(request.body,16_384);const value=JSON.parse(body);if(!value||Array.isArray(value)||typeof value!=="object")throw new Error("body");}
    catch{return fail("Проверьте заполненные поля",400);}
  }
  if(path==="login/challenge")claim=randomBytes(32).toString("base64url");
  if(path.startsWith("login/")&&(!claim||!tokenPattern.test(claim)))return fail("Начните вход заново",401);
  const url=new URL(`/api/internal/pauk/seller/${path}`,origin);
  if(method==="GET"){
    const input=new URL(request.url).searchParams;
    if(["clients","sales"].includes(path)){
      const page=input.get("page")||"0";if(!/^[0-9]{1,5}$/.test(page)||Number(page)>10000)return fail("Некорректная страница",400);url.searchParams.set("page",page);
    }
    if(path==="session"&&input.get("slug")){
      const slug=input.get("slug")!;if(!/^[A-Za-z0-9_-]{1,40}$/.test(slug))return fail("Кабинет не найден",404);url.searchParams.set("slug",slug);
    }
  }
  try{
    const response=await fetch(url,{method,body,cache:"no-store",redirect:"error",signal:AbortSignal.timeout(12_000),
      headers:{"X-Pauk-Store-Directory-Key":key,"X-Pauk-Client":client,"X-Pauk-Seller-Claim":claim||"",Accept:"application/json","Content-Type":"application/json",...(token?{Authorization:`Bearer ${token}`}:{})}});
    const value=JSON.parse(await bounded(response.body,1_200_000));
    if(!response.ok){
      if(response.status===401)jar.set(sessionCookie,"",{httpOnly:true,secure:true,sameSite:"strict",path:"/",maxAge:0});
      const messages: Record<number,string>={401:"Войдите через Telegram продавца",403:"Доступ магазина приостановлен или недостаточно прав",404:"Кабинет не найден",409:"Данные изменились. Обновите кабинет перед повтором",422:"Проверьте цены. Stars должны делиться пополам",429:"Подождите несколько минут"};
      if(path==="channels"&&response.status===422)return fail("Проверьте название, описание или имя бота",422);
      return fail(messages[response.status]||"Не удалось получить данные. Повторите позже",response.status>=500?502:response.status);
    }
    if(path==="login/challenge")jar.set(claimCookie,claim!,{httpOnly:true,secure:true,sameSite:"strict",path:"/",maxAge:300});
    if(typeof value.access_token==="string"&&tokenPattern.test(value.access_token)){
      jar.set(sessionCookie,value.access_token,{httpOnly:true,secure:true,sameSite:"strict",path:"/",maxAge:43_200});
      jar.set(claimCookie,"",{httpOnly:true,secure:true,sameSite:"strict",path:"/",maxAge:0});
    }
    delete value.access_token;
    if(path==="logout")jar.set(sessionCookie,"",{httpOnly:true,secure:true,sameSite:"strict",path:"/",maxAge:0});
    return NextResponse.json(value,{headers:security});
  }catch{return fail("Кабинет временно недоступен. Повторите позже",502);}
}
