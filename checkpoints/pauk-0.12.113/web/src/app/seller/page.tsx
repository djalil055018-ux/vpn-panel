import { SellerCabinet } from "@/components/seller-cabinet";
import Link from "next/link";
import {getSession} from "@/lib/auth";
import {getStoreDirectory,type StoreDirectory} from "@/lib/store-directory";
import {Sidebar} from "@/components/sidebar";
import {ThemeSwitch} from "@/components/theme-switch";
import {NavIcon} from "@/components/ui/nav-icon";
export const dynamic="force-dynamic";
export default async function SellerPage({searchParams}:{searchParams:Promise<{page?:string}>}){
  const session=await getSession();
  if(session?.role!=="owner")return <SellerCabinet />;
  const query=await searchParams;
  const page=query.page&&/^[0-9]{1,4}$/.test(query.page)?Number(query.page):0;
  let data:StoreDirectory|null=null;
  try{data=await getStoreDirectory(null,page);}catch{}
  return <div className="app-shell"><Sidebar user={session.user} role="owner"/><main className="content seller-content"><div className="workspace-toolbar"><span>Рабочее пространство <span aria-hidden="true">/</span> <strong>Магазины</strong></span><ThemeSwitch/></div><header className="page-header"><div><p className="eyebrow">РЕЖИМ ВЛАДЕЛЬЦА</p><h1>Кабинеты продавцов</h1><p>Выберите магазин. Подтверждение в Telegram продавца не требуется.</p></div><Link className="button ghost" href="/partners/stores">Управление магазинами →</Link></header>
    {!data?<p className="seller-error" role="alert">Список магазинов временно недоступен.</p>:<><div className="seller-stores">{data.shops?.map(shop=><article className="seller-card" key={shop.id}><span className="server-symbol"><NavIcon name="clients" width={22} height={22}/></span><h2>{shop.name}</h2><p>Клиентов: {shop.client_count||0}</p><Link className="button primary" href={`/seller/${shop.slug}`}>Открыть кабинет →</Link></article>)}</div>
      {!data.shops?.length&&<section className="panel empty-state"><h2>На этой странице магазинов нет</h2><p>Добавляйте продавцов в разделе управления магазинами.</p></section>}<nav className="seller-pager" aria-label="Страницы магазинов"><span>Всего магазинов: {data.total}</span><div>{page>0&&<Link className="button ghost" href={`/seller?page=${page-1}`}>Назад</Link>}<span>Страница {page+1}</span>{(page+1)*data.size<data.total&&<Link className="button ghost" href={`/seller?page=${page+1}`}>Далее</Link>}</div></nav></>}
  </main></div>;
}
