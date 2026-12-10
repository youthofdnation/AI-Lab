"""Opt-in smoke test. Only connects to the loopback fixture from google-mail.test.mjs."""
import asyncio
import json
import os
from pathlib import Path
from urllib.parse import urlparse

from google.antigravity import Agent, LocalOpenAIAgentConfig, policy, types, workflows

async def check_status():
    result = await workflows.call_tool("rian-synthetic-mail/mail_status", device="TEST-MAIL-01")
    return result

async def main():
    url = os.environ["RIAN_TEST_URL"]
    target = urlparse(url)
    if target.hostname != "127.0.0.1" or target.scheme != "http" or target.path != "/v2/google-mail/mcp":
        raise ValueError("Only the local synthetic fixture is supported")
    profile = json.loads(Path(__file__).with_name("mcp_config.json").read_text("utf-8"))
    names = profile["mcpServers"]["rian-synthetic-mail"]["enabledTools"]
    token = os.environ.pop("RIAN_TEST_TOKEN")
    mcp = types.McpStreamableHttpServer(name="rian-synthetic-mail", url=url,
        headers={"Authorization": "Bearer " + token}, enabled_tools=names, force_all_tools_eager=True)
    config = LocalOpenAIAgentConfig(
        base_url="http://127.0.0.1:9/v1", model="unused-local-model",
        mcp_servers=[mcp], capabilities=types.CapabilitiesConfig(
            file_reads=False, file_writes=False, command_execution=False, subagents=False, mcp=True),
        policies=[policy.deny_all(), *policy.allow(mcp, ["mail_status"])],
        workspaces=[os.getcwd()], app_data_dir=str(Path.cwd() / "data"),
    )
    async with Agent(config) as agent:
        await agent.run_workflow(workflow=check_status)

if __name__ == "__main__":
    asyncio.run(main())
