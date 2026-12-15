import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { prisma } from '@/lib/prisma';

export async function POST(req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  const body = await req.json();
  const invoice = await prisma.invoice.findUnique({ where: { id: params.id } });
  if (invoice.userId !== session.user.id) return new NextResponse(null, { status: 403 });
  await prisma.payment.update({ where: { id: body.paymentId, invoiceId: invoice.id }, data: { shared: true } });
  return NextResponse.json({ ok: true });
}
