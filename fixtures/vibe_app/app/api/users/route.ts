import { NextResponse } from "next/server";
import { admin } from "@/lib/supabase-admin";

export async function POST(request: Request) {
  const body = await request.json();
  const { data, error } = await admin.from("profiles").insert({
    email: body.email,
    full_name: body.full_name,
  });
  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
  return NextResponse.json({ profile: data });
}
