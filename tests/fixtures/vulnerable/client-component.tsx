'use client';

export function AdminClientWidget() {
  // Vulnerable: exposing service role via NEXT_PUBLIC_
  const adminKey = process.env.NEXT_PUBLIC_ADMIN_SERVICE_ROLE;
  return adminKey ? 'configured' : 'missing';
}
