"use server";

import { z } from "zod";

import type { FormState } from "@/app/orgs/actions";
import { requireUser } from "@/lib/auth";

const ticketInput = z.object({
  subject: z.string().trim().min(1, "Add a subject.").max(200),
  message: z.string().trim().min(1, "Describe the problem.").max(5000, "Messages are limited to 5,000 characters."),
});

export async function createSupportTicket(_prev: FormState, formData: FormData): Promise<FormState> {
  const parsed = ticketInput.safeParse({ subject: formData.get("subject"), message: formData.get("message") });
  if (!parsed.success) return { error: parsed.error.issues[0]?.message };
  const { supabase, user } = await requireUser();
  const { error } = await supabase
    .from("support_tickets")
    .insert({ user_id: user.id, email: user.email ?? "", subject: parsed.data.subject, message: parsed.data.message });
  if (error) return { error: "Could not send the message." };
  return { message: "Thanks, we will get back to you by e-mail." };
}
