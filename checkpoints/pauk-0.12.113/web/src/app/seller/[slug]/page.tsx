import {notFound} from "next/navigation";
import {SellerCabinet} from "@/components/seller-cabinet";
import {getSession} from "@/lib/auth";
import {sellerAdminBySlug} from "@/lib/seller-admin";
export const dynamic="force-dynamic";
export default async function SellerShopPage({params}:{params:Promise<{slug:string}>}){
  const {slug}=await params;if(!/^[A-Za-z0-9_-]{1,40}$/.test(slug))notFound();
  if((await getSession())?.role==="owner"){
    let shop;
    try{shop=await sellerAdminBySlug(slug);}catch{return <p role="alert">Магазин временно недоступен. <a href="/partners/stores">Вернуться к магазинам</a></p>;}
    if(!shop)notFound();
    return <SellerCabinet key={shop.id} ownerShopId={shop.id}/>;
  }
  return <SellerCabinet slug={slug}/>;
}
