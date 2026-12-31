import { useEffect, useState } from 'react';
import { api } from '../../api';
import { SettingsHistory } from '../../components/SettingsHistory';
import { Field, Button } from '../../components/ui/Controls';

type Network = {client_dns:string;client_mtu:number};
const fields = {client_dns:'DNS',client_mtu:'MTU'};
const select = ({client_dns,client_mtu}:Network) => ({client_dns,client_mtu});

export function ClientSettings() {
  const [saved,setSaved] = useState<Network>();
  const [form,setForm] = useState<Network>();
  const [pending,setPending] = useState(false);
  const [error,setError] = useState('');
  const [message,setMessage] = useState('');

  useEffect(() => {
    let live = true;
    api.getSettings().then(value => {
      if (!live) return;
      const data = select(value);
      setSaved(data);
      setForm(data);
    }).catch(() => { if (live) setError('Не удалось получить параметры клиентов'); });
    return () => { live=false; };
  },[]);

  if (!form || !saved) return error ? <p role="alert" className="text-bad">{error}</p> : null;
  const changed: Partial<Network> = {};
  if (form.client_dns !== saved.client_dns) changed.client_dns = form.client_dns;
  if (form.client_mtu !== saved.client_mtu) changed.client_mtu = form.client_mtu;
  const update = (patch: Partial<Network>) => {
    setForm({...form,...patch});
    setError('');
    setMessage('');
  };

  return <form className="bg-card border border-line rounded-2xl p-4 sm:p-6 mb-4 space-y-3"
    onSubmit={async event => {
      event.preventDefault();
      if (pending || !Object.keys(changed).length) return;
      setPending(true);
      setError('');
      try {
        const value = select(await api.updateSettings(changed));
        setSaved(value);
        setForm(value);
        setMessage('Сохранено. Изменения появятся в новых конфигурациях и при следующем обновлении подписок.');
      } catch (reason) {
        setError(reason instanceof Error ? reason.message : 'Не удалось сохранить параметры клиентов');
      } finally { setPending(false); }
    }}>
    <h3 className="font-semibold text-ink">Параметры клиентов</h3>
    <p className="text-sm text-muted">Общие для подписок. Публичный адрес сервиса задаётся отдельно в настройках панели.</p>
    <div className="grid gap-3 sm:grid-cols-2">
      <Field label="DNS для клиентов" required disabled={pending} value={form.client_dns}
        onChange={event=>update({client_dns:event.target.value})} />
      <Field label="MTU клиентов" required disabled={pending} type="number" min={576} max={1500} value={form.client_mtu}
        onChange={event=>update({client_mtu:Number(event.target.value)})} />
    </div>
    <p className="text-xs text-muted">Для DNS укажите от одного до четырёх IP-адресов через запятую. MTU задаётся в байтах от 576 до 1500.</p>
    <SettingsHistory key={JSON.stringify(saved)} scope="panel" fields={fields} current={form} onDraft={update}/>
    {error && <p role="alert" className="text-bad text-sm">{error}</p>}
    {message && <p role="status" className="text-ok text-sm">{message}</p>}
    <Button type="submit" disabled={pending || !Object.keys(changed).length}>{pending?'Сохранение…':'Сохранить параметры клиентов'}</Button>
  </form>;
}
