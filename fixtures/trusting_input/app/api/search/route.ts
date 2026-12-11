import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase";
import { db } from "@/lib/db";

export async function GET(request: Request) {
  const supabase = createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }
  const { searchParams } = new URL(request.url);
  const term = searchParams.get("q") ?? "";
  const rows = await db.query(`select id, name from products where name like '%${term}%'`);
  return NextResponse.json({ results: rows });
}
