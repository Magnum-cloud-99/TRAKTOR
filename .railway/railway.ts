// TRAKTOR on-demand on Railway (primary free host).
//
// Free plan (checked 2026-12-22, docs.railway.com/pricing/free-plan):
// $0/month, $5 usage credit every month, no credit card, 1 project /
// 3 services, each up to 1 vCPU + 0.5 GB RAM. Container services run
// serverless: they sleep after 5-10 minutes without outbound traffic
// and wake on the next request; sleeping costs nothing. New accounts
// start on a 30-day Trial ($5 once, services do NOT sleep) — after the
// trial, switch the workspace to the Free plan and redeploy, or the
// service stops. Connecting a verifiable GitHub account matters: an
// unverified Limited Trial restricts outbound network access, which a
// search engine cannot live with.
//
// This file is Railway Infrastructure as Code, applied with the Railway
// CLI (`railway config plan` / `railway config apply`) after login.
// Deploying from the dashboard instead is equally fine; then set the
// same variables by hand (exact taps in deploy/cloud/README.id.md).
// The generated token is sealed in Railway and never stored in Git.
import { defineRailway, github, project, service } from "railway/iac";

export default defineRailway(() => {
  const traktor = service("traktor-magnum", {
    source: github("Magnum-cloud-99/TRAKTOR", {
      // On-demand work lives here until Jono merges it; then use main.
      branch: "upgrade-traktor-semua",
    }),
    build: {
      builder: "DOCKERFILE",
      dockerfilePath: "deploy/cloud/Dockerfile",
    },
    healthcheck: "/healthz",
    healthcheckTimeout: 300,
    replicas: 1,
    env: {
      TRAKTOR_TOKEN: { generator: "${{secret(64)}}", isSealed: true },
      SEARXNG_SECRET: { generator: "${{secret(64)}}", isSealed: true },
      TRAKTOR_REQUIRE_TOKEN: "1",
      RUSTXNG_PROFILE: "lite",
      SEARXNG_BIND_ADDRESS: "0.0.0.0",
      SEARXNG_ENABLE_METRICS: "0",
      RUST_LOG: "warn",
      // Dashboard deploys read this to find the cloud Dockerfile.
      RAILWAY_DOCKERFILE_PATH: "deploy/cloud/Dockerfile",
    },
  });

  return project("traktor-magnum", {
    resources: [traktor],
  });
});
