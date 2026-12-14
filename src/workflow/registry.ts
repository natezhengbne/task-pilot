import type {
  WorkflowDefinition,
  WorkflowMetadata,
  WorkflowParamSpec,
} from "./types.ts";

export class WorkflowValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WorkflowValidationError";
  }
}

export class WorkflowRegistry {
  private readonly workflows = new Map<string, WorkflowDefinition>();

  register<TParams extends Record<string, unknown>>(
    definition: WorkflowDefinition<TParams>,
  ): void {
    const id = definition.id.trim();
    if (!id) {
      throw new Error("Workflow definition `id` must be a non-empty string.");
    }
    this.workflows.set(id, definition as unknown as WorkflowDefinition);
  }

  get(id: string): WorkflowDefinition | undefined {
    return this.workflows.get(id.trim());
  }

  list(): WorkflowMetadata[] {
    return [...this.workflows.values()].map((wf) => ({
      id: wf.id,
      name: wf.name,
      description: wf.description,
      params: wf.params,
      steps: wf.steps,
    }));
  }

  validateAndNormalizeParams(
    definition: WorkflowDefinition,
    rawParams: Record<string, unknown> = {},
  ): Record<string, unknown> {
    const normalized: Record<string, unknown> = {};

    for (const spec of definition.params) {
      const raw = rawParams[spec.name];
      const value = this.coerceParam(spec, raw);
      if (value === undefined) {
        if (spec.required) {
          throw new WorkflowValidationError(
            `Parameter "${spec.name}" is required for workflow "${definition.id}".`,
          );
        }
        if (spec.default !== undefined) {
          normalized[spec.name] = spec.default;
        }
        continue;
      }
      normalized[spec.name] = value;
    }

    return normalized;
  }

  private coerceParam(
    spec: WorkflowParamSpec,
    raw: unknown,
  ): string | number | boolean | undefined {
    if (raw === undefined || raw === null) {
      return undefined;
    }

    switch (spec.type) {
      case "string":
      case "upload-file": {
        const str = String(raw).trim();
        if (!str) return spec.required ? undefined : "";
        return str;
      }

      case "enum": {
        const str = String(raw).trim();
        if (!str) return undefined;
        if (spec.options && spec.options.length > 0 && !spec.options.includes(str)) {
          throw new WorkflowValidationError(
            `Parameter "${spec.name}" must be one of: ${spec.options.join(", ")}.`,
          );
        }
        return str;
      }

      case "boolean": {
        if (typeof raw === "boolean") return raw;
        if (typeof raw === "string") {
          const lower = raw.trim().toLowerCase();
          if (lower === "true" || lower === "1" || lower === "yes") return true;
          if (lower === "false" || lower === "0" || lower === "no") return false;
        }
        if (typeof raw === "number") return raw !== 0;
        throw new WorkflowValidationError(
          `Parameter "${spec.name}" must be a boolean.`,
        );
      }

      case "integer":
      case "number": {
        const num = typeof raw === "number" ? raw : Number(String(raw).trim());
        if (!Number.isFinite(num)) {
          throw new WorkflowValidationError(
            `Parameter "${spec.name}" must be a valid number.`,
          );
        }
        if (spec.type === "integer" && !Number.isInteger(num)) {
          throw new WorkflowValidationError(
            `Parameter "${spec.name}" must be an integer.`,
          );
        }
        if (spec.min !== undefined && num < spec.min) {
          throw new WorkflowValidationError(
            `Parameter "${spec.name}" must be >= ${spec.min}.`,
          );
        }
        if (spec.max !== undefined && num > spec.max) {
          throw new WorkflowValidationError(
            `Parameter "${spec.name}" must be <= ${spec.max}.`,
          );
        }
        return num;
      }
    }
  }
}
