import {notFound} from "next/navigation";
import {requireSession} from "@/lib/auth";
import {SellerCabinet} from "@/components/seller-cabinet";
import "@/app/seller/seller.css";
export const dynamic="force-dynamic";
export default async function OwnerCabinetPage({params}:{params:Promise<{id:string}>}){
  if((await requireSession()).role!=="owner")notFound();
  const {id}=await params;if(!/^[1-9][0-9]{0,9}$/.test(id)||Number(id)>2147483647)notFound();
  return <SellerCabinet key={id} ownerShopId={Number(id)} embedded/>;
}
