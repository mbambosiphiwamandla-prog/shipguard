"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase";

export default function NotesPage() {
  const router = useRouter();
  const [notes, setNotes] = useState<unknown[]>([]);

  useEffect(() => {
    const supabase = createClient();
    supabase.auth.getUser().then(({ data }) => {
      if (!data.user) {
        router.push("/login");
        return;
      }
      fetch("/api/notes")
        .then((res) => res.json())
        .then((json) => setNotes(json.notes ?? []));
    });
  }, [router]);

  return <main>{notes.length} notes</main>;
}
