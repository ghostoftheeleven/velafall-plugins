import { useState } from 'react';
import { api } from '../../api';
import { Button } from '../../components/ui/Controls';
import { useFeedback } from '../../components/ui/feedback-context';
import type { PluginWorkspaceViewProps } from '../../components/PluginWorkspaceView';
import { extensionFor } from './providers';

export function ChooseProfile({ servers, plugin, onChanged }: PluginWorkspaceViewProps) {
  const { confirm, toast } = useFeedback();
  const provider = extensionFor(plugin.id);
  const choices = servers.filter(s => !s.protocol && !s.remote_panel_id && (s.has_ssh_key || s.has_ssh_password));
  const [selected, setSelected] = useState('');
  const [busy, setBusy] = useState(false);
  if (!provider || !choices.length) return null;
  const target = choices.find(server => String(server.id) === selected);
  const prepare = async () => {
    if (!target || busy) return;
    if (!await confirm({ title: 'Добавить сервер в ' + plugin.name + '?',
      message: target.name + ' · Будут созданы параметры протокола. Установка на сервер запускается отдельно.',
      confirmLabel: 'Подготовить' })) return;
    setBusy(true);
    try {
      await api.updateServer(target.id, { protocol: provider.protocol });
      onChanged();
      toast('Сервер подготовлен. Проверьте параметры перед установкой.', 'success');
    } catch (error) {
      toast(error instanceof Error ? error.message : 'Не удалось подготовить сервер', 'error');
    } finally { setBusy(false); }
  };
  return <section className="flex flex-wrap gap-3 items-center border border-line rounded-xl p-3 text-sm">
    <select aria-label="Сервер без протокола" className="control-field min-w-0 max-w-full" value={target ? selected : ''}
      disabled={busy} onChange={event => setSelected(event.target.value)}>
      <option value="">Выберите сервер без протокола</option>
      {choices.map(s => <option value={s.id} key={s.id}>{s.name} · {s.host}</option>)}
    </select>
    <Button disabled={!target || busy} onClick={prepare}>Подготовить сервер</Button>
  </section>;
}
