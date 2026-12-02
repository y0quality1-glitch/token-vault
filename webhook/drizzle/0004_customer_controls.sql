CREATE TABLE "customer_deny_rules" (
	"id" text PRIMARY KEY NOT NULL,
	"kind" text NOT NULL,
	"value" text NOT NULL,
	"reason" text DEFAULT '' NOT NULL,
	"created_by" text NOT NULL,
	"created_at" timestamp(3) with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "decision_log" (
	"id" text PRIMARY KEY NOT NULL,
	"at" timestamp(3) with time zone NOT NULL,
	"method" text NOT NULL,
	"path" text NOT NULL,
	"org_id" text,
	"actor_type" text,
	"actor_id" text,
	"actor_name" text,
	"purpose" text,
	"request_id" text,
	"secret_id" text,
	"outcome" text NOT NULL,
	"reason" text
);
--> statement-breakpoint
CREATE INDEX "decision_log_at_idx" ON "decision_log" USING btree ("at");--> statement-breakpoint
CREATE INDEX "decision_log_actor_idx" ON "decision_log" USING btree ("actor_id");