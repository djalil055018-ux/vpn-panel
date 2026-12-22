import {notFound} from "next/navigation";
import {requireSession} from "@/lib/auth";
import {SellerCabinet} from "@/components/seller-cabinet";
import "@/app/seller/seller.css";
export const dynamic="force-dynamic";
export default async function OwnerCabinetPage({params,searchParams}:{params:Promise<{id:string}>;searchParams:Promise<{section?:string}>}){
  if((await requireSession()).role!=="owner")notFound();
  const {id}=await params;if(!/^[1-9][0-9]{0,9}$/.test(id)||Number(id)>2147483647)notFound();
  const channels=(await searchParams).section==="channels";
  return <SellerCabinet key={id+(channels?"-channels":"")} ownerShopId={Number(id)} embedded openChannels={channels}/>;
}
