import * as providers from './providers';
import { vpnApi } from './api';
import { subscribersApi } from './subscribers';
import { bridgesApi } from './bridges-api';
import { ChooseProfile } from './ChooseProfile';
import { InstallLogsModal } from './InstallLogsModal';
import { ProtocolParams } from './ProtocolParams';
import { AddSubscriberModal } from './AddSubscriberModal';
import { SubscriptionModal } from './SubscriptionModal';
import { ProtocolBadge } from './ProtocolBadge';
import { SyncOperations } from './SyncOperations';
import { Workspace } from './Workspace';
import { Traffic } from './Traffic';
import { ProbesCard } from './ProbesCard';
import { guide } from './panel-guide';

export function create(enabled: (id: string) => boolean = () => true) {
  return {
    profile: providers,
    api: { ...vpnApi, ...subscribersApi, ...bridgesApi },
    views: { ChooseProfile, InstallLogsModal, ProtocolParams, AddSubscriberModal, SubscriptionModal,
      ProtocolBadge, SyncOperations, Workspace, Traffic, ProbesCard },
    guide: guide(enabled),
  };
}
