import React, { useState } from 'react';
import { ClientSettings } from './ClientSettings';
import { NodeUpdatesCard } from '../amneziawg/NodeUpdatesCard';
import type { PluginWorkspaceViewProps } from '../../components/PluginWorkspaceView';

const SubscribersList = React.lazy(() => import('./SubscribersList').then((m) => ({ default: m.SubscribersList })));
const SubscriptionSettingsView = React.lazy(() => import('./SubscriptionSettingsView').then((m) => ({ default: m.SubscriptionSettingsView })));
const BridgesView = React.lazy(() => import('./BridgesView').then((m) => ({ default: m.BridgesView })));
const PartnersView = React.lazy(() => import('./PartnersView').then((m) => ({ default: m.PartnersView })));

export function Workspace({ activeSection: currentSection, children, readOnly, subscribers,
  subscriptionBase, servers, publicUrl, onChanged, onAddSubscriber, onEditSubscriber,
  onShowSubscription, onSubscriberUpdated, onSubscriberDeleted, onSubscriptionUrlChange,
}: PluginWorkspaceViewProps & { children: React.ReactNode }) {
  const subscriptionActive = !readOnly && currentSection === 'subscription';
  const [subscriptionVisited, setSubscriptionVisited] = useState(subscriptionActive);
  if (subscriptionActive && !subscriptionVisited) setSubscriptionVisited(true);
  const subscriptionMounted = subscriptionVisited || subscriptionActive;
  const subscriptionPane = subscriptionMounted ? (
    <div hidden={!subscriptionActive}>
      <ClientSettings />
      <SubscriptionSettingsView subscribers={subscribers} publicUrl={subscriptionBase} />
    </div>
  ) : null;

  return <>
    {subscriptionPane && (
      <React.Suspense fallback={<div className="py-16 text-center text-xs text-faint">Загрузка раздела…</div>}>
        {subscriptionPane}
      </React.Suspense>
    )}
    <React.Suspense fallback={<div className="py-16 text-center text-xs text-faint">Загрузка раздела…</div>}>
      {subscriptionActive ? null : children ? (
        children
      ) : currentSection === 'subscribers' ? (
        <SubscribersList
          subscribers={subscribers}
          onAddSubscriber={onAddSubscriber}
          onEditSubscriber={onEditSubscriber}
          onShowSubscription={onShowSubscription}
          onSubscriberUpdated={onSubscriberUpdated}
          onSubscriberDeleted={onSubscriberDeleted}
        />
      ) : currentSection === 'bridges' ? (
        <BridgesView servers={servers} onSubscriptionUrlChange={onSubscriptionUrlChange} />
      ) : currentSection === 'partners' ? (
        <PartnersView servers={servers} publicUrl={publicUrl} onChanged={onChanged} />
      ) : currentSection === 'updates' ? (
        <NodeUpdatesCard onChanged={onChanged} />
      ) : currentSection === 'nodes' ? (
        <div className="bg-card border border-line rounded-2xl p-8 text-center text-xs text-muted">
          Клиентский модуль плагина не загружен. Обновите или переустановите плагин в каталоге плагинов, чтобы открыть раздел нод.
        </div>
      ) : null}
    </React.Suspense>
  </>;
}
