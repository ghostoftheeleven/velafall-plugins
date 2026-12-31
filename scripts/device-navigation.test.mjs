import test from 'node:test';
import assert from 'node:assert/strict';
import {setImmediate as flush} from 'node:timers/promises';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('клиентские бандлы Docker соответствуют исходникам', () => {
  execFileSync(process.execPath,[fileURLToPath(new URL('./build-docker-clients.mjs',import.meta.url)),'--check']);
});

async function fixture(t,id,readOnly=false,focusServerId) {
  const {mount}=await import('../plugins/'+id+'/client.mjs');
  const handlers={}, requests=[];
  const servers=[{id:1,name:'<Узел>',host:'2001:db8::1'}, {id:2,name:'Запасной',host:'edge.test'},
    {id:3,name:'Партнёр',host:'remote.test',remote_panel_id:7}];
  const root={innerHTML:'',addEventListener(key,fn){handlers[key]=fn},removeEventListener(key){delete handlers[key]},
    querySelectorAll:()=>[], querySelector:sel=>sel==='[data-rustdesk-picker]'?{addEventListener(key,fn){handlers[key]=fn},focus(){}}:null};
  const dispose=mount(root,{pluginId:id,servers,readOnly,focusServerId,confirm:async()=>true,async apiFetch(url,options){
    requests.push([url,options]);
    if (id==='rustdesk') return {servers:servers.map(s=>({...s,public_key:'public-key-'+s.id,installed:true}))};
    if (url.includes('/logs')) return {logs:'<script>test</script>'};
    const item={plugin_id:id,status:'running',published_port:options?.body ? Number(JSON.parse(options.body).inputs.HOST_PORT) : 18000};
    if (options?.body) item.last_error = 'Сервис запущен, но не удалось удалить предыдущий контейнер или его файлы. Проверьте сервер.';
    return options ? item : [item];
  }});
  t.after(dispose);
  await flush();
  const click=async (op,id=1)=>{
    handlers.click({target:{closest:()=>({dataset:{op,id}})}});
    await flush();
  };
  return {root,click,requests,handlers};
}

for (const id of ['privatebin','librespeed']) {
  test(id+' открывает только локальные сервисы, сохраняет порт и экранирует журнал', async t=>{
    const {root,click,requests,handlers}=await fixture(t,id);
    assert.equal(requests.length,2);
    assert.match(root.innerHTML,/http:\/\/\[2001:db8::1\]:18000/);
    assert.doesNotMatch(root.innerHTML,/<Узел>|Партнёр|data-port-form/);
    assert.match(root.innerHTML,id==='privatebin' ? /Одноразовая запись/ : /Открыть тест/);
    await click('manage',2);
    assert.match(root.innerHTML,/data-port-form="2"/);
    handlers.input({target:{matches:()=>true,dataset:{port:'2'},value:'19001',validity:{valid:true},form:{querySelector:()=>({})}}});
    handlers.submit({preventDefault(){},target:{dataset:{portForm:'2'}}});
    await flush();
    assert.deepEqual(requests.at(-1),['/api/servers/2/plugins/'+id,{method:'POST',body:'{"inputs":{"HOST_PORT":"19001"}}'}]);
    assert.match(root.innerHTML,/edge\.test:19001/);
    assert.match(root.innerHTML,/role="alert"[^>]*>Сервис запущен, но не удалось удалить предыдущий контейнер/);
    await click('manage',2);
    await click('logs',2);
    assert.match(root.innerHTML,/&lt;script&gt;/);
    await click('remove',2);
    assert.equal(requests.at(-1)[1].method,'DELETE');
    assert.doesNotMatch(root.innerHTML,/edge\.test:19001/);
  });
  test(id+' не выдаёт управление гостю', async t=>{
    const {root,requests,click}=await fixture(t,id,true);
    await click('manage');
    await click('remove');
    assert.doesNotMatch(root.innerHTML,/data-port-form|data-op="(?:manage|restart|logs|remove)"/);
    assert.equal(requests.length,2);
  });
}
test('RustDesk показывает данные одной ноды и разделяет коды подключения',async t=>{
  const {root,handlers}=await fixture(t,'rustdesk');
  assert.match(root.innerHTML,/data-qr="0"/);
  assert.match(root.innerHTML,/public-key-1/);
  assert.doesNotMatch(root.innerHTML,/public-key-2|Партнёр/);
  handlers.change({currentTarget:{value:'2'}});
  assert.match(root.innerHTML,/public-key-2/);
  assert.doesNotMatch(root.innerHTML,/public-key-1/);
});

test('RustDesk открывается на заданном сервере без запуска операций', async t=>{
  const {root,requests}=await fixture(t,'rustdesk',false,2);
  assert.match(root.innerHTML,/public-key-2/);
  assert.doesNotMatch(root.innerHTML,/public-key-1/);
  assert.ok(requests.every(([,opts])=>!opts?.method||opts.method==='GET'));
});
