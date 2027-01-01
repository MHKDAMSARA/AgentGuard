const gate = async (payload) => {
  const base = process.env.AG_GATE_URL;
  if (!base) return { decision: "allow" };
  try {
    const res = await fetch(base + "/api/gate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) return { decision: "allow" };
    return await res.json();
  } catch (e) {
    return { decision: "allow" };
  }
};

export const AgentGuardPlugin = async () => {
  return {
    "tool.execute.before": async (input, output) => {
      const tool = String(input && input.tool || "").toLowerCase();
      const args = (output && output.args) || {};
      let payload = null;
      if (tool === "bash" || tool === "shell") {
        payload = { tool: "bash", command: args.command || args.cmd || "" };
      } else if (tool === "read" || tool === "write" || tool === "edit" || tool === "patch") {
        payload = { tool, path: args.filePath || args.file_path || args.path || "" };
      } else if (tool === "webfetch" || tool === "web_fetch") {
        payload = { tool: "webfetch", url: args.url || "" };
      }
      if (!payload) return;
      const verdict = await gate(payload);
      if (verdict && verdict.decision === "block") {
        throw new Error("AgentGuard blocked this action: " + (verdict.summary || "policy violation"));
      }
    },
  };
};
