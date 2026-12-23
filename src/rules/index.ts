import { RuleDefinition } from '../types.js';
import { missingRlsEnableRule } from './missing-rls-enable.js';
import { permissiveUsingTrueRule } from './permissive-using-true.js';
import { missingTenantFilterRule } from './missing-tenant-filter.js';
import { clientExposedServiceRoleRule } from './client-exposed-service-role.js';
import { unsignedWebhookEndpointRule } from './unsigned-webhook-endpoint.js';
import { unindexedForeignKeyRule } from './unindexed-foreign-key.js';
import { publicStorageBucketWriteRule } from './public-storage-bucket-write.js';
import { viewMissingSecurityInvokerRule } from './view-missing-security-invoker.js';
import { securityDefinerHardeningRule } from './security-definer-hardening.js';
import { postgrestDefaultPrivilegesRule } from './postgrest-default-privileges.js';
import { overbroad42501GrantRule } from './overbroad-42501-grant.js';
import { nextjsMiddlewareOnlyAuthRule } from './nextjs-middleware-only-auth.js';
import { pooledConnectionSetLeakRule } from './pooled-connection-set-leak.js';

export const ALL_RULES: RuleDefinition[] = [
  missingRlsEnableRule,
  permissiveUsingTrueRule,
  missingTenantFilterRule,
  clientExposedServiceRoleRule,
  unsignedWebhookEndpointRule,
  unindexedForeignKeyRule,
  publicStorageBucketWriteRule,
  viewMissingSecurityInvokerRule,
  securityDefinerHardeningRule,
  postgrestDefaultPrivilegesRule,
  overbroad42501GrantRule,
  nextjsMiddlewareOnlyAuthRule,
  pooledConnectionSetLeakRule
];
