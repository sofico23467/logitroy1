const express=require('express'),{Pool}=require('pg'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),crypto=require('crypto'),path=require('path');
const SECRET=process.env.JWT_SECRET,PROD=process.env.NODE_ENV==='production';
if(!SECRET||SECRET.length<16){console.error('Задайте JWT_SECRET (длинная случайная строка)');process.exit(1)}
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_SSL==='false'||!PROD?false:{rejectUnauthorized:false}});
const Qr=(t,p)=>pool.query(t,p),app=express();app.set('trust proxy',1);
app.use((q,s,n)=>{s.set({'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin','Content-Security-Policy':"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"});n()});
app.use(express.json({limit:'10mb'}));
app.use((q,s,n)=>q.method!=='GET'&&!q.is('json')?s.status(415).json({error:'Неверный формат запроса'}):n());
const W=f=>(q,s,n)=>f(q,s,n).catch(e=>{console.error(e);s.status(500).json({error:'Ошибка сервера'})});
const ck=q=>Object.fromEntries((q.headers.cookie||'').split(';').map(x=>x.trim().split('=')).filter(a=>a[0]).map(([k,...v])=>[k,decodeURIComponent(v.join('='))]));
const setTok=(s,u)=>s.setHeader('Set-Cookie',`t=${jwt.sign({id:u.id},SECRET,{expiresIn:'7d'})}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${PROD?'; Secure':''}`);
const hits=new Map(),limited=q=>{const t=Date.now(),a=(hits.get(q.ip)||[]).filter(x=>t-x<9e5);a.push(t);hits.set(q.ip,a);return a.length>20};
const pub=u=>({id:u.id,cid:u.cid,name:u.name,phone:u.phone,email:u.email,pos:u.pos,role:u.role,objs:u.objs,blocked:u.blocked?1:0});
const byId=async id=>(await Qr('select * from users where id=$1',[id])).rows[0];
const canon=o=>JSON.stringify(o,(k,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.entries(v).sort()):v);
async function state(u){const[c,t,d]=await Promise.all([Qr('select * from companies where id=$1',[u.cid]),Qr('select * from users where cid=$1 order by name',[u.cid]),Qr('select data,version from docs where cid=$1',[u.cid])]);return{user:pub(u),company:c.rows[0],team:t.rows.map(pub),data:d.rows[0].data,v:d.rows[0].version}}
const auth=async(q,s,n)=>{try{const u=await byId(jwt.verify(ck(q).t||'',SECRET).id);if(!u||u.blocked)throw 0;q.u=u;n()}catch(e){s.status(401).json({error:'Требуется вход'})}};
const adm=(q,s,n)=>q.u.role==='admin'?n():s.status(403).json({error:'Только для администратора'}),ROLES=['admin','emp','acc'];
app.post('/api/register',W(async(q,s)=>{if(limited(q))return s.status(429).json({error:'Слишком много попыток, подождите'});const b=q.body,e=String(b.email||'').trim().toLowerCase();
 if(!b.name||!b.admin||!/^(\d{10}|\d{12})$/.test(b.inn||'')||!e||String(b.pass||'').length<6)return s.status(400).json({error:'Проверьте поля: ИНН — 10 или 12 цифр, пароль — не короче 6 символов'});
 if((await Qr('select 1 from users where email=$1',[e])).rows.length)return s.status(409).json({error:'Этот email уже зарегистрирован'});
 const cid=crypto.randomUUID(),uid=crypto.randomUUID(),h=await bcrypt.hash(b.pass,10),cl=await pool.connect();
 try{await cl.query('begin');await cl.query('insert into companies(id,name,inn,kpp,ogrn,addr,phone,email) values($1,$2,$3,$4,$5,$6,$7,$8)',[cid,b.name,b.inn,b.kpp||'',b.ogrn||'',b.addr||'',b.phone||'',e]);
 await cl.query('insert into users(id,cid,name,phone,email,pos,role,objs,pass_hash) values($1,$2,$3,$4,$5,$6,$7,$8,$9)',[uid,cid,b.admin,b.phone||'',e,'Администратор','admin','"all"',h]);
 await cl.query('insert into docs(cid,data) values($1,$2)',[cid,JSON.stringify({objects:[],deliveries:[],dep:{ya:{bal:0,ops:[]},dv:{bal:0,ops:[]}}})]);await cl.query('commit')}catch(x){await cl.query('rollback');throw x}finally{cl.release()}
 const u=await byId(uid);setTok(s,u);s.json(await state(u))}));
app.post('/api/login',W(async(q,s)=>{if(limited(q))return s.status(429).json({error:'Слишком много попыток, подождите'});const u=(await Qr('select * from users where email=$1',[String(q.body.email||'').trim().toLowerCase()])).rows[0];
 if(!u||!(await bcrypt.compare(String(q.body.pass||''),u.pass_hash)))return s.status(401).json({error:'Неверный email или пароль'});if(u.blocked)return s.status(403).json({error:'Доступ заблокирован администратором'});setTok(s,u);s.json(await state(u))}));
app.post('/api/logout',(q,s)=>{s.setHeader('Set-Cookie','t=; HttpOnly; Path=/; Max-Age=0');s.json({ok:1})});
app.get('/api/me',auth,W(async(q,s)=>s.json(await state(q.u))));
app.put('/api/data',auth,W(async(q,s)=>{const{objects,deliveries,dep,v,contacts}=q.body,u=q.u;if(!Array.isArray(objects)||!Array.isArray(deliveries)||!dep||!dep.ya||!dep.dv)return s.status(400).json({error:'Неверные данные'});
 const cur=(await Qr('select data from docs where cid=$1',[u.cid])).rows[0].data;if(u.role!=='admin'&&canon(objects)!==canon(cur.objects))return s.status(403).json({error:'Объекты может менять только администратор'});
const data={objects:objects.map(o=>({...o,cid:u.cid})),deliveries:deliveries.map(d=>({...d,cid:u.cid})),dep,contacts:Array.isArray(contacts)?contacts.slice(0,500):[]};
 const r=await Qr('update docs set data=$2,version=version+1 where cid=$1 and version=$3 returning version',[u.cid,JSON.stringify(data),v]);
 if(!r.rows.length)return s.status(409).json({error:'Данные изменил другой пользователь. Страница обновлена.'});s.json({v:r.rows[0].version})}));
app.put('/api/company',auth,adm,W(async(q,s)=>{
  const b=q.body;
  const l=Math.max(0,parseInt(b.low,10)||0);
  await Qr('update companies set low=$2,name=coalesce($3,name),inn=coalesce($4,inn),kpp=coalesce($5,kpp),ogrn=coalesce($6,ogrn),addr=coalesce($7,addr),phone=coalesce($8,phone),email=coalesce($9,email) where id=$1',[q.u.cid,l,b.name||null,b.inn||null,b.kpp||null,b.ogrn||null,b.addr||null,b.phone||null,b.email||null]);
  s.json({ok:1});
}));
app.post('/api/users',auth,adm,W(async(q,s)=>{const b=q.body,e=String(b.email||'').trim().toLowerCase();if(!b.name||!e||String(b.pass||'').length<6||!ROLES.includes(b.role))return s.status(400).json({error:'Проверьте поля формы'});
 if((await Qr('select 1 from users where email=$1',[e])).rows.length)return s.status(409).json({error:'Этот email уже занят'});
 await Qr('insert into users(id,cid,name,phone,email,pos,role,objs,pass_hash) values($1,$2,$3,$4,$5,$6,$7,$8,$9)',[crypto.randomUUID(),q.u.cid,b.name,b.phone||'',e,b.pos||'',b.role,JSON.stringify(b.objs||[]),await bcrypt.hash(b.pass,10)]);s.json({ok:1})}));
app.put('/api/users/:id',auth,adm,W(async(q,s)=>{
  const b=q.body,id=q.params.id,e=b.email?String(b.email).trim().toLowerCase():null;
  if(id===q.u.id&&(b.blocked||(b.role&&b.role!=='admin')))return s.status(400).json({error:'Нельзя заблокировать или понизить самого себя'});
  if(b.role&&!ROLES.includes(b.role))return s.status(400).json({error:'Неверная роль'});
  if(e&&(await Qr('select 1 from users where email=$1 and id<>$2',[e,id])).rows.length)return s.status(409).json({error:'Этот email уже занят'});
  let passHash=null;
  if(b.pass){
    if(String(b.pass).length<6)return s.status(400).json({error:'Пароль короче 6 символов'});
    passHash=await bcrypt.hash(String(b.pass),10);
  }
  await Qr('update users set name=coalesce($3,name),phone=coalesce($4,phone),email=coalesce($5,email),pos=coalesce($6,pos),role=coalesce($7,role),objs=coalesce($8::jsonb,objs),pass_hash=coalesce($9,pass_hash) where id=$1 and cid=$2',[id,q.u.cid,b.name||null,b.phone||null,e,b.pos||null,b.role||null,b.objs?JSON.stringify(b.objs):null,passHash]);
  s.json({ok:1});
}));
 if(id===q.u.id&&(b.blocked||(b.role&&b.role!=='admin')))return s.status(400).json({error:'Нельзя заблокировать или понизить самого себя'});if(b.role&&!ROLES.includes(b.role))return s.status(400).json({error:'Неверная роль'});
 if(e&&(await Qr('select 1 from users where email=$1 and id<>$2',[e,id])).rows.length)return s.status(409).json({error:'Этот email уже занят'});
 await Qr('update users set name=coalesce($3,name),phone=coalesce($4,phone),email=coalesce($5,email),pos=coalesce($6,pos),role=coalesce($7,role),objs=coalesce($8::jsonb,objs),blocked=coalesce($9,blocked) where id=$1 and cid=$2',[id,q.u.cid,b.name??null,b.phone??null,e,b.pos??null,b.role??null,b.objs===undefined?null:JSON.stringify(b.objs),b.blocked===undefined?null:!!b.blocked]);s.json({ok:1})}));
// --- ApiShip: статус, расчёт и заказ ---
app.get('/api/integration/status', auth, (q, s) => {
  s.json({
    connected: Boolean(process.env.APISHIP_TOKEN),
    demo: !process.env.APISHIP_TOKEN
  });
});

app.post('/api/delivery/calculate', auth, W(async (q, s) => {
  if (!process.env.APISHIP_TOKEN) {
    return s.status(400).json({ error: 'Не задан APISHIP_TOKEN в Render' });
  }
  const { from, to, weight, places, orderCost } = q.body;

  const rawFrom = String(from || '');
const rawTo = String(to || '');
const fullFrom = /москв/i.test(rawFrom) ? rawFrom : ('Москва, ' + rawFrom);
const fullTo = /москв/i.test(rawTo) ? rawTo : ('Москва, ' + rawTo);
const payload = {
  from: {
    countryCode: 'RU',
    city: 'Москва',
    addressString: fullFrom
  },
  to: {
    countryCode: 'RU',
    city: 'Москва',
    addressString: fullTo
  },
  places: [{
    quantity: 1,
    weight: Math.max(100, (Number(weight) || 1) * 1000),
    length: 30,
    width: 20,
    height: 20
  }],
  assessedCost: Number(orderCost) || 5000,
  pickupTypes: [1],      // 1 — забор курьером
  deliveryTypes: [1],    // 1 — доставка до подъезда/двери
  effectiveDate: new Date().toISOString()
};
console.log('ApiShip payload:', JSON.stringify(payload));
  const resp = await fetch('https://api.apiship.ru/v1/calculator', {
    method: 'POST',
    headers: {
      'Authorization': process.env.APISHIP_TOKEN,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(payload)
  });

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    console.error('ApiShip calculate error:', data);
    return s.status(500).json({ error: 'ApiShip: ошибка расчёта', details: data });
  }
const offers = {};

console.log('ApiShip RAW response:', JSON.stringify(data));

const items = [];
if (Array.isArray(data)) {
  items.push(...data);
} else if (Array.isArray(data.offers)) {
  items.push(...data.offers);
} else if (Array.isArray(data.tariffs)) {
  items.push(...data.tariffs);
} else {
  for (const k of Object.keys(data)) {
    if (Array.isArray(data[k])) {
      for (const g of data[k]) {
        if (Array.isArray(g.tariffs)) {
          for (const t of g.tariffs) {
            items.push({ ...t, providerKey: g.providerKey || t.providerKey });
          }
        } else {
          items.push(g);
        }
      }
    }
  }
}

const yaTariffs = [];
const dvTariffs = [];

for (const item of items) {
  const key = String(item.providerKey || item.provider || item.service || '').toLowerCase();
  const cost = Math.round(Number(item.deliveryCost ?? item.cost ?? item.totalCost ?? 0));
  const days = item.daysMin ?? item.daysMax ?? item.days ?? 1;
  const name = item.tariffName || item.name || '';
  const tariffId = item.tariffId ?? item.tariff_id ?? null;

  if (key.includes('yandex') || key.includes('yataxi')) {
    yaTariffs.push({ tariffId, name: name || 'Яндекс Доставка', cost, days: Number(days) });
  }
  if (key.includes('dostavista')) {
    dvTariffs.push({ tariffId, name: name || 'Достависта', cost, days: Number(days) });
  }
}

yaTariffs.sort((a, b) => a.cost - b.cost);
dvTariffs.sort((a, b) => a.cost - b.cost);

s.json({ offers: { ya: yaTariffs, dv: dvTariffs }, raw: data });
}));

app.post('/api/delivery/order', auth, W(async (q, s) => {
  if (!process.env.APISHIP_TOKEN) {
    return s.status(400).json({ error: 'Не задан APISHIP_TOKEN в Render' });
  }
  const { providerKey, from, to, weight, orderCost, clientName, clientPhone, tariffId, clientNumber } = q.body;
const items = [{
  description: 'Доставка',
  quantity: 1,
  assessedCost: Number(orderCost) || 5000,
  cost: 0,
  codCost: 0
}];
const place = {
  height: 20,
  length: 30,
  width: 20,
  weight: Math.max(100, (Number(weight) || 1) * 1000),
  items: items,
  orderItems: items
};

const payload = {
  providerKey: providerKey === 'ya' ? 'yataxi' : 'dostavista',
  tariffId: tariffId || undefined,
  clientNumber: clientNumber || ('LS-' + Date.now()),
  weight: Math.max(100, (Number(weight) || 1) * 1000),
  length: 30,
  width: 20,
  height: 20,
  pickupType: 1,
  deliveryType: 1,
  cost: {
    assessedCost: Number(orderCost) || 5000,
    codCost: 0
  },
  sender: {
    countryCode: 'RU',
    city: 'Москва',
    addressString: String(from || 'Москва'),
    contactName: clientName || 'Менеджер',
    phone: clientPhone || '+79990000000',
    companyName: 'Арт-Миди'
  },
  recipient: {
    countryCode: 'RU',
    city: 'Москва',
    addressString: String(to || 'Москва'),
    contactName: 'Получатель',
    phone: '+79990000000'
  },
   places: [place]
    };
 console.log('ORDER COST:', orderCost);
console.log('ORDER ITEMS:', JSON.stringify(items));
console.log('ORDER COST OBJECT:', JSON.stringify(payload.cost));
console.log('FULL PAYLOAD:', JSON.stringify(payload));

  const resp = await fetch('https://api.apiship.ru/v1/orders', {
    method: 'POST',
    headers: {
      'Authorization': process.env.APISHIP_TOKEN,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(payload)
  });

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    console.error('ApiShip order error:', data);
    return s.status(500).json({ error: 'ApiShip: ошибка заказа', details: data });
  }
  s.json(data);
}));
app.get('/api/delivery/balances', auth, W(async (q, s) => {
  if (!process.env.APISHIP_TOKEN) {
    return s.json({ balances: {}, raw: null, error: 'Нет APISHIP_TOKEN' });
  }
  const headers = {
    'Authorization': process.env.APISHIP_TOKEN,
    'Content-Type': 'application/json'
  };
  let raw = null, err = null, providersRaw = null;
  try {
    const resp = await fetch('https://api.apiship.ru/v1/provider-balances', { headers });
    const data = await resp.json().catch(() => ({}));
    if (resp.ok) raw = data; else err = data;
  } catch (e) { err = e.message; }
  try {
    const r2 = await fetch('https://api.apiship.ru/v1/lists/providers', { headers });
    if (r2.ok) providersRaw = await r2.json();
  } catch (e) {}
  console.log('ApiShip balances RAW:', JSON.stringify(raw));
  const balances = {};
  const list = Array.isArray(raw) ? raw : ((raw && (raw.providers || raw.balances || raw.data)) || []);
  for (const item of list) {
    const k = String(item.providerKey || item.provider || '').toLowerCase();
    const bal = item.balance ?? item.amount ?? item.value;
    if (k.includes('yandex') || k.includes('yataxi')) balances.ya = Number(bal);
    if (k.includes('dostavista')) balances.dv = Number(bal);
  }
  s.json({ balances, raw, providers: providersRaw, error: err });
}));
app.get('/api/geocode', auth, W(async (q, s) => {
  const addr = String(q.query.q || '').trim();
  if (!addr) return s.json({ ok: false, error: 'Пустой адрес' });
  try {
    const url = 'https://nominatim.openstreetmap.org/search?format=json&limit=1&accept-language=ru&q=' + encodeURIComponent(addr);
    const r = await fetch(url, {
      headers: {
        'User-Agent': 'logiStroy/1.0 (contact: art-midi@yandex.ru)',
        'Accept-Language': 'ru'
      }
    });
    const data = await r.json().catch(() => []);
    if (!Array.isArray(data) || !data.length) {
      return s.json({ ok: false, error: 'Адрес не найден на карте' });
    }
    const it = data[0];
    s.json({
      ok: true,
      lat: Number(it.lat),
      lon: Number(it.lon),
      display: it.display_name || addr
    });
  } catch (e) {
    console.error('Geocode error:', e.message);
    s.status(500).json({ ok: false, error: 'Ошибка геокодера' });
  }
}));
app.post('/api/webhook/apiship', W(async (q, s) => {
  try {
    const b = q.body || {};
    console.log('ApiShip webhook:', JSON.stringify(b));
    const orderId = b.orderId || b.id || (b.order && b.order.id) || null;
    const clientNumber = b.clientNumber || (b.order && b.order.clientNumber) || null;
    const number = b.number || null;
    const st = b.status || {};
    const statusKey = String(st.key || b.statusKey || b.status_key || st.code || '').toLowerCase();
    const statusName = String(st.name || st.title || b.statusName || st.description || '').toLowerCase();

    let mapped = null;
    if (statusKey.includes('deliver') || statusKey.includes('complete') || statusName.includes('доставлен')) mapped = 'Доставлена';
    else if (statusKey.includes('cancel') || statusName.includes('отмен')) mapped = 'Отменена';
    else if (statusKey.includes('picked') || statusName.includes('забрал')) mapped = 'Курьер забрал груз';
    else if (statusKey.includes('courier') || statusName.includes('курьер')) mapped = 'Курьер назначен';
    else if (statusKey.includes('transit') || statusKey.includes('delivering') || statusName.includes('пути')) mapped = 'В пути';
    else mapped = 'Ожидает подтверждения';

    if (!orderId && !clientNumber && !number) {
      return s.json({ ok: true, note: 'нет полей для сопоставления' });
    }

    const r = await Qr('select cid,version,data from docs');
    let updated = 0;
    for (const row of r.rows) {
      const data = row.data || {};
      const list = data.deliveries || [];
      let changed = false;
      for (const d of list) {
        const match =
          (orderId && d.apiOrderId === orderId) ||
          (clientNumber && d.num === clientNumber) ||
          (number && d.num === number);
        if (match) {
          d.status = mapped;
          d.apiStatus = statusKey || statusName;
          changed = true;
          updated++;
        }
      }
      if (changed) {
        await Qr('update docs set data=$2,version=version+1 where cid=$1 and version=$3',
          [row.cid, JSON.stringify(data), row.version]);
      }
    }
    console.log('ApiShip webhook updated:', updated, '→', mapped);
    s.json({ ok: true, updated, status: mapped });
  } catch (e) {
    console.error('webhook error:', e);
    s.status(500).json({ error: 'webhook error' });
  }
}));
app.use('/api',(q,s)=>s.status(404).json({error:'Не найдено'}));
app.get('/healthz',(q,s)=>s.send('ok'));
app.get('/logo.png', (q, s) => s.sendFile(path.join(__dirname, '7726f1f6-f6d4-4e0c-be1b-2df5bb4d9138.png')));
app.use(express.static(path.join(__dirname,'public')));
app.get('/logo-img', (q, s) => {
  const fs = require('fs');
  const p1 = path.join(__dirname, '7726f1f6-f6d4-4e0c-be1b-2df5bb4d9138.png');
  const p2 = path.join(__dirname, 'public', '7726f1f6-f6d4-4e0c-be1b-2df5bb4d9138.png');
  const p = fs.existsSync(p1) ? p1 : p2;
  if (!fs.existsSync(p)) return s.status(404).send('logo not found');
  s.sendFile(p);
});
(async()=>{await Qr(`create table if not exists companies(id text primary key,name text,inn text,kpp text,ogrn text,addr text,phone text,email text,low int default 5000);
create table if not exists users(id text primary key,cid text references companies(id),name text,phone text,email text unique,pos text,role text,objs jsonb,blocked boolean default false,pass_hash text);
create table if not exists docs(cid text primary key references companies(id),data jsonb not null,version int not null default 1)`);
app.listen(process.env.PORT || 3000, '0.0.0.0', () => console.log('logiStroy запущен'));
})().catch(e => {
  console.error(e);
  process.exit(1);
});
