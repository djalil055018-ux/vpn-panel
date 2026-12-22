export type SellerShop={id:number;name:string;slug:string;status:string;cabinet_url:string;purchase_url?:string;telegram_id?:string;owner_share_bps:number;seller_share_bps:number};
export type SellerPlan={id:number;name:string;description?:string;days:number;devices:number;traffic_gb:number;rub:number;stars:number;version:number;custom:boolean};
export type SellerBalance={currency:string;scale:number;earned:number;held:number;paid:number;reserved:number;available:number};
export type SellerSale={id:number;currency:string;scale:number;gross:number;owner:number;seller:number;status:string;paid_at:string;available_at:string;buyer:{name:string;username?:string;telegram_id:string}|null;plan:string;days:number};
export type SellerReport={pending_accounting?:number;sales:SellerSale[];balances:SellerBalance[];total:number;page:number;size:number};
export type SellerClient={id:number;telegram_id:string;username?:string;name:string;subscriptions:{account_id:string;name:string;status:string|null;expires_at:string|null;device_limit:number|null;traffic_limit_bytes?:number;used_traffic_bytes?:number}[]};
export type SellerClientPage={clients:SellerClient[];total:number;page:number;size:number};
