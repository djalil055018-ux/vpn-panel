"use server";
import {revalidatePath} from "next/cache";
import {sellerAdminRequest} from "@/lib/seller-admin";
export type ShopActionState={message?:string;ok?:boolean};
export async function createSellerShop(_:ShopActionState,form:FormData):Promise<ShopActionState>{
  const telegram=String(form.get("telegram_id")||""),name=String(form.get("name")||"").trim();
  const length = Array.from(name).length;
  if(!/^[1-9][0-9]{0,15}$/.test(telegram)||!Number.isSafeInteger(Number(telegram))||length<2||length>64)return {ok:false,message:"Введите Telegram ID продавца и название магазина (2–64 символа)"};
  try{await sellerAdminRequest(null,{telegram_id:Number(telegram),name});revalidatePath("/partners/stores");return {ok:true,message:"Магазин создан. Продавец может войти через /seller в вашем боте."};}
  catch(err){return {ok:false,message:(err as Error).message};}
}
export async function changeSellerStatus(_:ShopActionState,form:FormData):Promise<ShopActionState>{
  const id=String(form.get("profile")||""),status=form.get("status");
  if(!/^[1-9][0-9]{0,9}$/.test(id)||!["ACTIVE","SUSPENDED"].includes(String(status)))return {ok:false,message:"Обновите страницу перед изменением"};
  try{await sellerAdminRequest(Number(id),{status},true);revalidatePath("/partners/stores");return {ok:true,message:status==="ACTIVE"?"Магазин включён. Продавец может войти в кабинет.":"Магазин приостановлен, сессии продавца закрыты. История сохранена."};}
  catch(err){return {ok:false,message:(err as Error).message};}
}
