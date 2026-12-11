import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase";

export async function GET() {
  const supabase = createClient();
  const { data } = await supabase.from("notes").select("*");
  return NextResponse.json({ notes: data });
}
