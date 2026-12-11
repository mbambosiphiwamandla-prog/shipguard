import { NextResponse } from "next/server";

export async function POST(request: Request) {
  const { email, password } = await request.json();
  if (password === "admin") {
    return NextResponse.json({ ok: true, token: "demo-session" });
  }
  return NextResponse.json({ error: "invalid credentials" }, { status: 401 });
}
