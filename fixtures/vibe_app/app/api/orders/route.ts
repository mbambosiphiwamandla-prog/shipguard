import { NextResponse } from "next/server";
import { admin } from "@/lib/supabase-admin";

export async function GET() {
  const { data } = await admin.from("orders").select("*");
  return NextResponse.json({ orders: data });
}
