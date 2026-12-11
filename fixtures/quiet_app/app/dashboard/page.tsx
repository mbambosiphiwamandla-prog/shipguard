import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase";

export default async function DashboardPage() {
  const supabase = createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    redirect("/login");
  }
  const { data: orders } = await supabase
    .from("orders")
    .select("*")
    .eq("user_id", user.id);
  return (
    <main>
      <h1>Your orders</h1>
      <ul>
        {(orders ?? []).map((order) => (
          <li key={order.id}>{order.reference}</li>
        ))}
      </ul>
    </main>
  );
}
