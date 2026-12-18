import { createSupportTicket } from "@/app/support/actions";
import { ActionForm } from "@/components/action-form";
import { Card, Field, TextArea } from "@/components/ui";
import { requireUser } from "@/lib/auth";

export const metadata = { title: "Support" };

export default async function SupportPage() {
  await requireUser();
  return (
    <Card className="mx-auto max-w-lg">
      <h1 className="mb-4 text-2xl font-semibold">Contact support</h1>
      <ActionForm action={createSupportTicket} submitLabel="Send">
        <Field label="Subject" id="ticket-subject" name="subject" required maxLength={200} />
        <TextArea label="Message" id="ticket-message" name="message" required rows={6} maxLength={5000} />
      </ActionForm>
    </Card>
  );
}
