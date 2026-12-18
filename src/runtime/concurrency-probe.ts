export interface TenantProbeResult {
  passed: boolean;
  violations: string[];
}

export interface TenantRequestSpec<T> {
  tenantId: string;
  fetchRows: () => Promise<T[]>;
  extractTenantId: (row: T) => string;
}

/**
 * Runtime isolation probe to detect pooled-connection session-state leaks
 * (e.g., PgBouncer transaction pooling with session-level SET instead of SET LOCAL).
 */
export async function runConcurrentTenantIsolationProbe<T>(
  tenantA: TenantRequestSpec<T>,
  tenantB: TenantRequestSpec<T>,
  rounds = 10
): Promise<TenantProbeResult> {
  const violations: string[] = [];

  await Promise.all(
    Array.from({ length: rounds }, async (_, round) => {
      const [rowsA, rowsB] = await Promise.all([tenantA.fetchRows(), tenantB.fetchRows()]);

      for (const row of rowsA) {
        const owner = tenantA.extractTenantId(row);
        if (owner !== tenantA.tenantId) {
          violations.push(`Round ${round + 1}: tenantA received row owned by "${owner}"`);
        }
      }

      for (const row of rowsB) {
        const owner = tenantB.extractTenantId(row);
        if (owner !== tenantB.tenantId) {
          violations.push(`Round ${round + 1}: tenantB received row owned by "${owner}"`);
        }
      }
    })
  );

  return {
    passed: violations.length === 0,
    violations
  };
}
