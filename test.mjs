import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import test from "node:test"

import DuMateEnterprisePlugin, { _internal } from "./index.mjs"

const EXPECTED_MODEL_IDS = [
  "kimi-k3.2-flash",
  "minimax-m4",
  "ernie-v55-flash-preview",
  "glm-54",
  "qwen4-max",
  "kimi-k31",
  "glm-53",
  "glm-53-flash",
  "deepseek-v4-pro",
  "deepseek-v41-flash",
  "qwen38-flash",
]

test("exposes the complete 11-model tenant catalog", () => {
  assert.deepEqual(
    _internal.FALLBACK_MODELS.map((model) => model.id),
    EXPECTED_MODEL_IDS,
  )
})

test("registers all catalog models in Magpie with reasoning metadata", async () => {
  const plugin = await DuMateEnterprisePlugin()
  const config = { provider: {} }
  await plugin.config(config)

  const provider = config.provider["dumate-enterprise"]
  assert.equal(provider.api, "https://dumate-svc.baidu.com/gateway/apis/v1")
  assert.deepEqual(Object.keys(provider.models), EXPECTED_MODEL_IDS)
  assert.equal(provider.models["glm-54"].reasoning, true)
  assert.equal(provider.models["glm-54"].tool_call, true)
})

test("accepts a validated device ID from the environment", () => {
  const previousDeviceId = process.env.DUMATE_DEVICE_ID
  const previousDataDir = process.env.DUMATE_USER_DATA_DIR
  const emptyDir = mkdtempSync(join(tmpdir(), "dumate-enterprise-test-"))
  const deviceId = `1|windows.${"a".repeat(64)}`
  try {
    process.env.DUMATE_USER_DATA_DIR = emptyDir
    process.env.DUMATE_DEVICE_ID = deviceId
    assert.equal(_internal.readDesktopDeviceId(), deviceId)

    process.env.DUMATE_DEVICE_ID = "not-a-device-id"
    assert.equal(_internal.readDesktopDeviceId(), "")
  } finally {
    rmSync(emptyDir, { recursive: true, force: true })
    if (previousDeviceId === undefined) delete process.env.DUMATE_DEVICE_ID
    else process.env.DUMATE_DEVICE_ID = previousDeviceId
    if (previousDataDir === undefined) delete process.env.DUMATE_USER_DATA_DIR
    else process.env.DUMATE_USER_DATA_DIR = previousDataDir
  }
})

test("normalizes tenant API URLs and parses enterprise cookies", () => {
  assert.equal(
    _internal.tenantApiFromBaseUrl("https://example.test///"),
    "https://example.test/api/dumate-enterprise/app",
  )
  assert.deepEqual(
    _internal.parseCookieString('dumate_enterprise_sessionid="abc"; unused=1'),
    [
      { name: "dumate_enterprise_sessionid", value: "abc", domain: ".dumate.cn" },
      { name: "unused", value: "1", domain: ".dumate.cn" },
    ],
  )
})
