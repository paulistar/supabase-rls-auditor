export async function POST(req: Request): Promise<Response> {
  const payload = await req.json();
  // Vulnerable: no HMAC or signature verification
  return new Response(JSON.stringify({ received: true, id: payload.id }), { status: 200 });
}
