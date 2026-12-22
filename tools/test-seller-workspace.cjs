/* Real compiled Next UI, isolated Edge profile, intercepted synthetic API only. */
const {chromium} = require(process.env.PAUK_PLAYWRIGHT_MODULE || 'playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {spawn} = require('node:child_process');
if (!process.argv[2] || !process.env.PAUK_TEST_OUTPUT) throw new Error('Pass the standalone directory and set PAUK_TEST_OUTPUT');
const base = path.resolve(process.env.PAUK_TEST_OUTPUT); fs.mkdirSync(base, {recursive:true});
const origin = 'http://127.0.0.1:19833';
const shop = {id:1,name:'Aurora VPN',slug:'shop-aurora',status:'ACTIVE',cabinet_url:origin+'/seller/shop-aurora',purchase_url:'https://t.me/fixture_bot?start=store_shop-aurora',owner_share_bps:5000,seller_share_bps:5000};
let authorized=true, outage=false, delay=false, challenges=0, patches=[];
let plans=[{id:1,name:'VPN на 30 дней',days:30,devices:2,traffic_gb:0,rub:300,stars:200,version:1,custom:true}];
const report={sales:[{id:1,currency:'RUB',scale:100,gross:30000,owner:15000,seller:15000,status:'CREDITED',paid_at:'2026-11-22T12:00:00Z',available_at:'2026-11-29T12:00:00Z',buyer:{name:'Алексей Смирнов',telegram_id:'900000002'},plan:'VPN на 30 дней',days:30}],balances:[{currency:'RUB',scale:100,earned:150000,held:50000,paid:30000,reserved:0,available:70000},{currency:'XTR',scale:1,earned:100,held:0,paid:0,reserved:0,available:100}],total:2,page:0,size:25};
const log=fs.openSync(path.join(base,'seller-browser-server.log'),'w');
const server=spawn(process.execPath,['server.js'],{cwd:path.resolve(process.argv[2]),windowsHide:true,stdio:['ignore',log,log],env:{PATH:process.env.PATH,NODE_ENV:'production',HOSTNAME:'127.0.0.1',PORT:'19833',NEXT_TELEMETRY_DISABLED:'1',VPN_PLATFORM_PUBLIC_URL:'https://fixture.example',CONTROL_PLANE_URL:'https://127.0.0.1:19834',CUSTOMER_COMMERCE_ORIGIN:'https://127.0.0.1:19834',PAUK_STORE_DIRECTORY_KEY:'f'.repeat(48)}});
const errors=[];
let browser;
async function main(){
  for(let i=0;i<60;i++){
    try{const response=await fetch(origin+'/seller');if(response.ok)break;}catch{}
    if(i===59)throw new Error('Local compiled server did not start');
    await new Promise(resolve=>setTimeout(resolve,250));
  }
  browser=await chromium.launch({...(process.env.PAUK_TEST_BROWSER ? {executablePath:process.env.PAUK_TEST_BROWSER} : {}),headless:true,args:['--disable-background-networking','--disable-extensions','--no-first-run']});
  const context=await browser.newContext({viewport:{width:1440,height:1050},locale:'ru-RU',timezoneId:'Europe/Moscow',reducedMotion:'reduce'});
  await context.grantPermissions(['clipboard-read','clipboard-write'],{origin});
  await context.route('**/*',async route=>{
    const url=new URL(route.request().url());
    if(url.origin!==origin)return route.abort();
    if(!url.pathname.startsWith('/seller/api/'))return route.continue();
    const endpoint=url.pathname.slice('/seller/api/'.length), method=route.request().method();
    const respond=(status,data)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)}).catch(()=>{});
    if(endpoint==='login/challenge'){challenges++;return respond(200,{id:'a'.repeat(24),bot_url:'https://t.me/fixture_bot?start=seller_synthetic',expires_at:new Date(Date.now()+300000).toISOString()});}
    if(endpoint==='login/poll')return respond(200,authorized?{pending:false,shop}:{pending:true});
    if(!authorized)return respond(401,{error:'Войдите через Telegram продавца'});
    if(endpoint==='logout'){authorized=false;return respond(200,{logged_out:true});}
    if(endpoint==='session')return respond(200,{shop});
    if(endpoint==='clients'){
      if(delay)await new Promise(resolve=>setTimeout(resolve,800));
      if(outage)return respond(503,{error:'Синтетический сбой клиентов'});
      const page=Number(url.searchParams.get('page')||0);
      return respond(200,{page,total:27,size:25,clients:[{id:page+1,name:page?'Мария Иванова':'Алексей Смирнов',username:page?'maria':'alex',telegram_id:page?'900000003':'900000002',subscriptions:[{account_id:String(page+1),name:'Личная подписка',status:'ACTIVE',expires_at:'2026-12-22T12:00:00Z',device_limit:page?2:3,traffic_limit_bytes:0,used_traffic_bytes:3*1024**3}]}]});
    }
    if(endpoint==='sales')return respond(200,report);
    if(endpoint==='plans')return respond(200,{shop,plans});
    if(endpoint==='plans/1'&&method==='PATCH'){
      const body=route.request().postDataJSON();patches.push(body);
      plans=[{...plans[0],rub:body.price_rub,stars:body.price_stars,version:plans[0].version+1}];
      return respond(200,{saved:true,plans});
    }
    return respond(404,{error:'Unexpected synthetic API request'});
  });
  const page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));
  await page.goto(origin+'/seller/shop-aurora');
  await page.getByRole('heading',{name:'Aurora VPN',exact:true}).waitFor();
  await page.locator('.seller-metrics .metric-card').first().getByText('27',{exact:true}).waitFor();
  const nav=page.getByRole('navigation',{name:'Навигация продавца'});
  assert.deepEqual(await nav.getByRole('button').allTextContents(),['Обзор','Клиенты','Тарифы и цены','Продажи и баланс']);
  assert.equal(await page.locator('a[href="/nodes"],a[href="/settings"],a[href="/backups"],a[href="/administrators"]').count(),0);
  await page.getByRole('button',{name:'Копировать',exact:true}).click();
  assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),shop.purchase_url);
  await page.getByRole('button',{name:'Включить тёмную тему'}).click();
  assert.equal(await page.locator('html').getAttribute('data-theme'),'dark');
  await page.screenshot({path:path.join(base,'seller-workspace-overview-dark.png'),fullPage:true});
  await nav.getByRole('button',{name:'Клиенты',exact:true}).click();
  await page.getByRole('heading',{name:'Клиенты',exact:true}).waitFor();
  await page.getByText('Устройств: 3',{exact:true}).waitFor();
  await page.getByRole('searchbox').fill('нет такого клиента');
  await page.getByRole('heading',{name:'Клиент не найден на этой странице'}).waitFor();
  await page.getByRole('searchbox').fill('');
  await page.getByRole('button',{name:'Далее',exact:true}).click();
  await page.getByText('Мария Иванова',{exact:true}).waitFor();
  assert.equal(await page.getByRole('button',{name:'Далее',exact:true}).isDisabled(),true);
  await page.screenshot({path:path.join(base,'seller-workspace-clients-dark.png'),fullPage:true});
  await nav.getByRole('button',{name:'Тарифы и цены',exact:true}).click();
  const rub=page.getByLabel('Цена для клиента, ₽'), stars=page.getByLabel('Цена для клиента, Stars');
  await rub.fill('401');await stars.fill('202');
  await page.getByRole('button',{name:'Сохранить цену',exact:true}).click();
  await page.getByText('Цена сохранена для новых заказов.',{exact:false}).waitFor();
  assert.deepEqual(patches,[{price_rub:401,price_stars:202,version:1}]);
  await page.getByText('Вам 200,5 ₽ · владельцу столько же',{exact:true}).waitFor();
  await stars.fill('203');await page.getByRole('button',{name:'Сохранить цену',exact:true}).click();
  assert.equal(patches.length,1);assert.equal(await stars.evaluate(el=>el.validity.stepMismatch),true);
  await stars.fill('202');
  await nav.getByRole('button',{name:'Продажи и баланс',exact:true}).click();
  await page.getByRole('heading',{name:'Продажи и начисления',exact:true}).waitFor();
  await page.getByText('700 ₽',{exact:true}).waitFor();
  outage=true;await nav.getByRole('button',{name:'Обзор',exact:true}).click();
  await page.getByRole('alert').filter({hasText:'Синтетический сбой клиентов'}).waitFor();
  assert.equal(await page.locator('.seller-metrics .metric-card').nth(1).locator('strong').innerText(),'2');
  outage=false;await page.getByRole('button',{name:'Обновить',exact:true}).click();
  await page.locator('.seller-metrics .metric-card').first().getByText('27',{exact:true}).waitFor();
  delay=true;await nav.getByRole('button',{name:'Клиенты',exact:true}).click();
  await nav.getByRole('button',{name:'Продажи и баланс',exact:true}).click();
  await page.waitForTimeout(1000);delay=false;
  assert.equal(await page.getByRole('heading',{name:'Продажи и баланс',exact:true}).count(),1);
  await nav.getByRole('button',{name:'Обзор',exact:true}).click();
  await page.getByRole('heading',{name:'Aurora VPN',exact:true}).waitFor();
  await page.locator('.seller-view[aria-busy="false"]').waitFor();
  await page.getByRole('button',{name:'Включить светлую тему'}).click();
  await page.setViewportSize({width:390,height:844});
  await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  await page.screenshot({path:path.join(base,'seller-workspace-mobile-light.png'),fullPage:true});
  await page.getByRole('button',{name:'Меню',exact:false}).click();
  assert.equal(await page.getByRole('button',{name:'Закрыть',exact:false}).getAttribute('aria-expanded'),'true');
  await nav.getByRole('button',{name:'Клиенты',exact:true}).click();
  assert.equal(await page.getByRole('button',{name:'Меню',exact:false}).getAttribute('aria-expanded'),'false');
  await page.getByText('Устройств: 3',{exact:true}).waitFor();
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  await page.getByRole('button',{name:'Меню',exact:false}).click();
  await page.getByRole('button',{name:'Выйти из аккаунта',exact:true}).click();
  await page.getByRole('button',{name:'Войти через Telegram',exact:true}).waitFor();
  assert.equal(await page.getByText('Алексей Смирнов',{exact:true}).count(),0);
  await page.getByRole('button',{name:'Войти через Telegram',exact:true}).click();
  await page.getByRole('link',{name:'Подтвердить в Telegram',exact:false}).waitFor();
  assert.equal(challenges,1);authorized=true;
  await page.getByRole('heading',{name:'Aurora VPN',exact:true}).waitFor();
  assert.deepEqual(errors,[]);
  const result={passed:true,compiled_next:true,real_edge_browser:true,desktop_dark:true,mobile_light:true,mobile_no_page_overflow:true,seller_navigation_only:true,customer_limits_rendered:true,search_and_pagination:true,price_update_with_version_and_half_share:true,invalid_stars_blocked:true,partial_outage_recovery:true,stale_request_cancelled:true,logout_clears_data:true,telegram_challenge_poll_ui:true,clipboard_link:true,page_errors:errors,real_messages_or_payments:false};
  fs.writeFileSync(path.join(base,'seller-workspace-browser-result.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result));
}
main().catch(e=>{console.error(e);process.exitCode=1;}).finally(async()=>{if(browser)await browser.close();server.kill();fs.closeSync(log);});

