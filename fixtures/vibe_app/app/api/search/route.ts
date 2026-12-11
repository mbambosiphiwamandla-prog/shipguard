import { NextResponse } from "next/server";
import { db } from "@/lib/db";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const term = searchParams.get("q") ?? "";
  const rows = await db.query(`select id, name from products where name like '%${term}%'`);
  return NextResponse.json({ results: rows });
}
