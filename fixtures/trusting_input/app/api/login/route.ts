import { NextResponse } from "next/server";

export async function POST(request: Request) {
  const body = await request.json();
  if (body.password === "admin") {
    return NextResponse.json({ ok: true, admin: true });
  }
  if (request.body.isAdmin) {
    return NextResponse.json({ ok: true, elevated: true });
  }
  return NextResponse.json({ error: "invalid credentials" }, { status: 401 });
}
