import {NextResponse} from "next/server";
import {getSession} from "@/lib/auth";
import {installationOrigin} from "@/lib/installation-origin";
import {getStoreDirectory} from "@/lib/store-directory";
import {ownerSellerPrice,sellerAdminRequest,ownerSellerChannels} from "@/lib/seller-admin";
export const dynamic="force-dynamic";
export const runtime="nodejs";
const headers={"Cache-Control":"private, no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff"};
const fail=(error:string,status:number)=>NextResponse.json({error},{status,headers});

async function handle(request:Request,context:{params:Promise<{id:string;path:string[]}>}){
  const session=await getSession();if(!session)return fail("Войдите в панель владельца",401);
  if(session.role!=="owner")return fail("Кабинет доступен только владельцу панели",403);
  const {id,path}=await context.params,route=path.join("/");
  if(!/^[1-9][0-9]{0,9}$/.test(id)||Number(id)>2147483647)return fail("Магазин не найден",404);
  const target=Number(id),method=request.method;
  const channel=async(input?:Record<string,unknown>)=>{
    try {
      const response=await ownerSellerChannels(target,input);
      if(!response.ok){
        const messages:Record<number,string>={
          403:"Магазин неактивен",404:"Магазин не найден",
          409:"Обновите данные. Проверьте имя бота и убедитесь, что он не привязан к другому магазину.",
          422:input?.action==="publish"?"Проверьте название и описание сайта":"Проверьте токен в BotFather. Нужен отдельный бот без активного вебхука.",
        };
        return fail(messages[response.status]||"Не удалось проверить настройки. Повторите позже.",response.status>=500?502:response.status);
      }
      const {slug,name,description,accent,site_url,site_enabled,can_edit,version,status,username,bot_username,reviewed_at}=await response.json();
      return NextResponse.json({slug,name,description,accent,site_url,site_enabled,can_edit,version,status,username,bot_username,reviewed_at},{headers});
    }catch{return fail("Сервис магазинов временно недоступен",502);}
  };
  if(method==="GET"&&route==="channels")return channel();
  if(method==="GET"&&/^(session|clients|plans|sales)$/.test(route)){
    const raw=new URL(request.url).searchParams.get("page")||"0";
    if(!/^[0-9]{1,5}$/.test(raw)||Number(raw)>10000)return fail("Некорректная страница",400);
    try{
      if(route==="clients")return NextResponse.json(await getStoreDirectory(target,Number(raw)),{headers});
      const data=await sellerAdminRequest(target,undefined,false,Number(raw));
      return NextResponse.json(route==="session"?{shop:data.shop,actor:"owner"}:route==="plans"?{shop:data.shop,plans:data.plans}:data.report,{headers});
    }catch{return fail("Данные магазина временно недоступны",502);}
  }
  if(method!=="PATCH"||(route!=="channels"&&!/^plans\/[1-9][0-9]{0,9}$/.test(route)))return fail("Страница не найдена",404);
  const expectedOrigin=installationOrigin(process.env.VPN_PLATFORM_PUBLIC_URL);
  if(!expectedOrigin||request.headers.get("origin")!==expectedOrigin||request.headers.get("x-pauk-seller")!=="1")return fail("Обновите страницу перед изменением",403);
  if(!request.headers.get("content-type")?.startsWith("application/json"))return fail("Нужен запрос JSON",415);
  let value:Record<string,unknown>;
  try{
    const reader=request.body?.getReader();let size=0;const chunks:Uint8Array[]=[];
    if(!reader)return fail("Проверьте цены",400);
    try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>4096){await reader.cancel();return fail("Слишком большой запрос",413);}chunks.push(value);}}
    finally{reader.releaseLock();}
    value=JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if(route==="channels"){
      if(!value||typeof value!=="object"||Array.isArray(value)||!Number.isSafeInteger(value.version))return fail("Проверьте форму",422);
      const fields=value.action==="publish"?"accent,action,description,name,site_enabled,version":
        value.action==="submit"?"action,token,version":["approve","reject","disconnect"].includes(String(value.action))?"action,version":"";
      if(Object.keys(value).sort().join(",")!==fields||!fields)return fail("Проверьте поля заявки",422);
      return channel(value);
    }
    if(!value||Array.isArray(value)||typeof value!=="object"||Object.keys(value).sort().join(",")!=="price_rub,price_stars,version")return fail("Проверьте заполненные поля",422);
    if(![value.price_rub,value.price_stars,value.version].every(v=>typeof v==="number"&&Number.isSafeInteger(v)&&v>=0&&v<=2147483647)||Number(value.price_stars)%2)return fail("Цены целые; Stars должны делиться пополам",422);
  }catch{return fail("Проверьте заполненные поля",400);}
  try{
    const response=await ownerSellerPrice(target,Number(path[1]),value as {price_rub:number;price_stars:number;version:number});
    if(!response.ok)return fail(response.status===409?"Цена уже изменилась. Обновите кабинет":response.status===404?"Тариф или магазин не найден":"Не удалось изменить цену",response.status>=500?502:response.status);
    return NextResponse.json(await response.json(),{headers});
  }catch{return fail("Не удалось подтвердить изменение. Обновите кабинет перед повтором",502);}
}
export {handle as GET,handle as PATCH};
