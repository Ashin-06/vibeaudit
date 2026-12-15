import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { prisma } from '@/lib/prisma';

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  const invoice = await prisma.invoice.findFirst({ where: { id: params.id, userId: session.user.id } });
  return NextResponse.json(invoice);
}

export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (!session) return new NextResponse(null, { status: 401 });
  await prisma.invoice.delete({ where: { id: params.id, userId: session.user.id } });
  return new NextResponse(null, { status: 204 });
}
