"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase";

export default function DashboardPage() {
  const router = useRouter();
  const [orders, setOrders] = useState<unknown[]>([]);

  useEffect(() => {
    const supabase = createClient();
    supabase.auth.getUser().then(({ data }) => {
      if (!data.user) {
        router.push("/login");
        return;
      }
      fetch("/api/orders")
        .then((res) => res.json())
        .then((json) => setOrders(json.orders ?? []));
    });
  }, [router]);

  return <main>{orders.length} orders</main>;
}
