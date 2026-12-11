import { NextResponse } from "next/server";
import { admin } from "@/lib/supabase-admin";

export async function POST(request: Request) {
  const userId = request.headers["x-user-id"];
  const body = await request.json();
  if (!body.isAdmin) {
    return NextResponse.json({ error: "forbidden" }, { status: 403 });
  }
  await admin.from("profiles").update({ role: body.role }).eq("id", userId);
  return NextResponse.json({ ok: true });
}
