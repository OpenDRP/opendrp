import { describe, expect, it } from "vitest";
import { collect, modulePackage, render, verify } from "./licenses";

describe("browser license files", () => {
  const inventory = collect(process.cwd(), { "lazy.js": ["node_modules/react"] });
  const files = render(inventory);

  it("preserves nested versions and checks lazy imports against the lock", () => {
    expect(modulePackage("C:\\app\\node_modules\\recharts\\node_modules\\react-is\\index.js?commonjs"))
      .toBe("node_modules/recharts/node_modules/react-is");
    expect(modulePackage("/app/node_modules/@radix-ui/react-dialog/dist/index.js"))
      .toBe("node_modules/@radix-ui/react-dialog");
    expect(() => collect(process.cwd(), { "lazy.js": ["node_modules/missing"] })).toThrow("missing");
  });

  it("includes source, icon, embedded and helper notices", () => {
    verify(files, inventory);
    const text = files["THIRD_PARTY_NOTICES.txt"];
    for (const credit of ["Copyright (c) 2023 shadcn", "Cole Bemis", "Lucide Contributors",
      "Nathan Rajlich", "Anton Korzunov", "Formidable Labs", "/d3-voronoi", "Robert Penner",
      "Vladimir Agafonkin", "Fabian Hiller", "Joe Bell", "Luke Edwards",
      "react-dom@", "@radix-ui/react-dialog@", "tailwindcss@"]) {
      expect(text).toContain(credit);
    }
  });

  it("rejects an omitted package and a changed attribution", () => {
    const notices = inventory.notices.filter(n => n.path !== "node_modules/react");
    expect(() => verify(render({ ...inventory, notices }), inventory)).toThrow("react@");
    const name = "THIRD_PARTY_NOTICES.txt";
    const altered = files[name].replace("2023 shadcn", "2023 missing");
    expect(() => verify({ ...files, [name]: altered }, inventory)).toThrow("shadcn-ui");
  });

  it.each(["LICENSE.txt", "THIRD_PARTY_NOTICES.txt"])("rejects SPA HTML in %s", name => {
    expect(() => verify({ ...files, [name]: "<html>app</html>" }, inventory)).toThrow();
  });
});
