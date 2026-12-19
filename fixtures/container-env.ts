export interface RuntimeEnvironmentConfig {
  mode: "in-process" | "testcontainers";
  baseUrl: string;
}

export function getRuntimeConfig(): RuntimeEnvironmentConfig {
  const mode =
    process.env.QA_ENV_MODE === "testcontainers" ? "testcontainers" : "in-process";
  const baseUrl = process.env.SUT_BASE_URL ?? "http://127.0.0.1:4100";
  return { mode, baseUrl };
}
