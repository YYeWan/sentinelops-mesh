// Strict zero-dependency JSON Schema validator for tool inputs, outputs, and agent handoffs.
// Enforces type safety, required fields, additionalProperties rejection, enums, and bounds.

export function validateSchema(schema, value, path = "$") {
  const errors = [];
  _validate(schema, value, path, errors);
  return { valid: errors.length === 0, errors };
}

function _validate(schema, value, path, errors) {
  if (!schema || typeof schema !== "object") return;

  if (schema.nullable && value === null) return;

  if (schema.enum && !schema.enum.some((e) => JSON.stringify(e) === JSON.stringify(value))) {
    errors.push(`${path}: value ${JSON.stringify(value)} not in enum [${schema.enum.join(", ")}]`);
    return;
  }

  switch (schema.type) {
    case "object": {
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        errors.push(`${path}: expected object, got ${Array.isArray(value) ? "array" : typeof value}`);
        return;
      }
      const req = Array.isArray(schema.required) ? schema.required : [];
      for (const key of req) {
        if (!Object.hasOwn(value, key) || value[key] === undefined) {
          errors.push(`${path}.${key}: missing required property`);
        }
      }
      const props = schema.properties || {};
      for (const [k, v] of Object.entries(value)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") {
          errors.push(`${path}.${k}: forbidden prototype key`);
          continue;
        }
        if (!Object.hasOwn(props, k)) {
          if (schema.additionalProperties === false) {
            errors.push(`${path}.${k}: unexpected additional property`);
          }
          continue;
        }
        _validate(props[k], v, `${path}.${k}`, errors);
      }
      break;
    }
    case "array": {
      if (!Array.isArray(value)) {
        errors.push(`${path}: expected array, got ${typeof value}`);
        return;
      }
      if (Number.isInteger(schema.minItems) && value.length < schema.minItems) {
        errors.push(`${path}: array length ${value.length} < minItems ${schema.minItems}`);
      }
      if (Number.isInteger(schema.maxItems) && value.length > schema.maxItems) {
        errors.push(`${path}: array length ${value.length} > maxItems ${schema.maxItems}`);
      }
      if (schema.items) {
        value.forEach((item, idx) => _validate(schema.items, item, `${path}[${idx}]`, errors));
      }
      break;
    }
    case "string": {
      if (typeof value !== "string") {
        errors.push(`${path}: expected string, got ${typeof value}`);
        return;
      }
      if (Number.isInteger(schema.minLength) && value.length < schema.minLength) {
        errors.push(`${path}: length ${value.length} < minLength ${schema.minLength}`);
      }
      if (Number.isInteger(schema.maxLength) && value.length > schema.maxLength) {
        errors.push(`${path}: length ${value.length} > maxLength ${schema.maxLength}`);
      }
      if (schema.pattern && !(new RegExp(schema.pattern).test(value))) {
        errors.push(`${path}: string "${value}" does not match pattern ${schema.pattern}`);
      }
      break;
    }
    case "integer":
    case "number": {
      if (typeof value !== "number" || !Number.isFinite(value)) {
        errors.push(`${path}: expected ${schema.type}, got ${typeof value}`);
        return;
      }
      if (schema.type === "integer" && !Number.isInteger(value)) {
        errors.push(`${path}: expected integer, got float ${value}`);
      }
      if (typeof schema.minimum === "number" && value < schema.minimum) {
        errors.push(`${path}: ${value} < minimum ${schema.minimum}`);
      }
      if (typeof schema.maximum === "number" && value > schema.maximum) {
        errors.push(`${path}: ${value} > maximum ${schema.maximum}`);
      }
      break;
    }
    case "boolean": {
      if (typeof value !== "boolean") {
        errors.push(`${path}: expected boolean, got ${typeof value}`);
      }
      break;
    }
    default:
      break;
  }
}
