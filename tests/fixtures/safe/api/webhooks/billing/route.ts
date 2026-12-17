import crypto from 'node:crypto';

export async function POST(req: Request): Promise<Response> {
  const signature = req.headers.get('x-signature') ?? '';
  const body = await req.text();
  const expected = crypto.createHmac('sha256', process.env.WEBHOOK_SECRET ?? '').update(body).digest('hex');

  const sigBuf = Buffer.from(signature);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return new Response('Invalid signature', { status: 401 });
  }

  return new Response('OK', { status: 200 });
}
