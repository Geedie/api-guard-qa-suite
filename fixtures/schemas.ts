import { z } from "zod";

export const LoginResponseSchema = z.object({
  access_token: z.string().min(10),
  role: z.enum(["ADMIN", "USER"]),
  tenant_id: z.string().min(1),
});

export const WorkspaceSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(3),
  tenantId: z.string().min(1),
});

export const OrderSchema = z.object({
  id: z.string().min(1),
  workspaceId: z.string().min(1),
  tenantId: z.string().min(1),
  item: z.string().min(1),
  quantity: z.number().int().min(1).max(100),
  totalPrice: z.number().positive(),
  status: z.enum(["CREATED", "CANCELLED"]),
});

export const UserProfileSchema = z.object({
  id: z.string().min(1),
  username: z.string().min(1),
  role: z.enum(["ADMIN", "USER"]),
  tenantId: z.string().min(1),
});
