import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import {
  createCompany,
  deleteCompany,
  listCompanies,
  updateCompany,
  type CompanyCreateInput,
  type CompanyUpdateInput,
} from "../api/endpoints";
import type { Company } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { InlineError, Spinner } from "../components/Spinner";
import { useToast } from "../components/toast";
import { useDocumentTitle } from "../hooks/useDocumentTitle";

const PRODUCTS = [
  "Sentinel IDS Enterprise",
  "Sentinel NIDS Core",
  "Sentinel Managed SOC",
  "Sentinel Edge Fleet",
  "Custom",
];

const ROLES: Array<"analyst" | "admin" | "viewer"> = ["analyst", "admin", "viewer"];

const inputClass =
  "rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-hidden";

function generateStrongPassword(length = 16): string {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const digits = "23456789";
  const symbols = "!@#$%&*?";
  const all = upper + lower + digits + symbols;
  const bytes = new Uint32Array(length);
  crypto.getRandomValues(bytes);
  const chars = [
    upper[bytes[0] % upper.length],
    lower[bytes[1] % lower.length],
    digits[bytes[2] % digits.length],
    symbols[bytes[3] % symbols.length],
  ];
  for (let i = 4; i < length; i++) {
    chars.push(all[bytes[i] % all.length]);
  }
  return chars.join("");
}

interface ProvisionedBanner {
  companyName: string;
  companyCode: string;
  product: string;
  username: string;
  email: string;
  password: string;
}

export default function Companies() {
  useDocumentTitle("Companies & Access");
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const { success, error: toastError } = useToast();

  const [search, setSearch] = useState("");
  const [productFilter, setProductFilter] = useState("");
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<Company | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [banner, setBanner] = useState<ProvisionedBanner | null>(null);
  const [removeTarget, setRemoveTarget] = useState<Company | null>(null);
  const [resetTarget, setResetTarget] = useState<Company | null>(null);
  const [resetPassword, setResetPassword] = useState("");
  const [resetError, setResetError] = useState<string | null>(null);

  // Form fields
  const [name, setName] = useState("");
  const [companyCode, setCompanyCode] = useState("");
  const [industry, setIndustry] = useState("");
  const [contactName, setContactName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [selectedProduct, setSelectedProduct] = useState(PRODUCTS[0]);
  const [customProduct, setCustomProduct] = useState("");
  const [maxSensors, setMaxSensors] = useState("10");
  const [notes, setNotes] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<"analyst" | "admin" | "viewer">("analyst");

  const companiesQuery = useQuery({
    queryKey: ["companies", "list", { search, productFilter }],
    queryFn: () =>
      listCompanies({
        search: search || undefined,
        product: productFilter || undefined,
        page_size: 200,
      }),
    enabled: user?.role === "admin",
  });

  function invalidate() {
    void queryClient.invalidateQueries({ queryKey: ["companies"] });
  }

  function resetForm() {
    setName("");
    setCompanyCode("");
    setIndustry("");
    setContactName("");
    setContactEmail("");
    setSelectedProduct(PRODUCTS[0]);
    setCustomProduct("");
    setMaxSensors("10");
    setNotes("");
    setUsername("");
    setPassword("");
    setRole("analyst");
    setEditing(null);
    setFormError(null);
    setShowForm(false);
  }

  const saveMutation = useMutation({
    mutationFn: async () => {
      const product =
        selectedProduct === "Custom" ? customProduct.trim() || "Custom Deployment" : selectedProduct;
      if (editing) {
        const payload: CompanyUpdateInput = {
          name,
          company_code: companyCode || undefined,
          industry: industry || undefined,
          contact_name: contactName || undefined,
          contact_email: contactEmail,
          product,
          max_sensors: Number(maxSensors) || 1,
          notes: notes || undefined,
          role,
        };
        const updated = await updateCompany(editing.id, payload);
        return { kind: "update" as const, company: updated };
      }
      const payload: CompanyCreateInput = {
        name,
        company_code: companyCode || undefined,
        industry: industry || undefined,
        contact_name: contactName || undefined,
        contact_email: contactEmail,
        product,
        max_sensors: Number(maxSensors) || 5,
        notes: notes || undefined,
        username,
        password,
        role,
      };
      const created = await createCompany(payload);
      return { kind: "create" as const, company: created.company, rawPassword: password };
    },
    onSuccess: (res) => {
      invalidate();
      if (res.kind === "create") {
        setBanner({
          companyName: res.company.name,
          companyCode: res.company.company_code,
          product: res.company.product,
          username: res.company.username,
          email: res.company.contact_email,
          password: res.rawPassword,
        });
        success(`Company "${res.company.name}" provisioned with login ID "${res.company.username}".`);
      } else {
        success(`Company "${res.company.name}" updated.`);
      }
      resetForm();
    },
    onError: (err: Error) => setFormError(err.message),
  });

  const toggleActive = useMutation({
    mutationFn: (company: Company) =>
      updateCompany(company.id, { is_active: !company.is_active }),
    onSuccess: (_res, company) => {
      invalidate();
      success(`Company "${company.name}" ${company.is_active ? "disabled" : "enabled"}.`);
    },
    onError: (err: Error) => toastError(err.message),
  });

  const resetPasswordMutation = useMutation({
    mutationFn: ({ company, nextPassword }: { company: Company; nextPassword: string }) =>
      updateCompany(company.id, { password: nextPassword }),
    onSuccess: (updated, vars) => {
      setBanner({
        companyName: updated.name,
        companyCode: updated.company_code,
        product: updated.product,
        username: updated.username,
        email: updated.contact_email,
        password: vars.nextPassword,
      });
      setResetTarget(null);
      setResetPassword("");
      setResetError(null);
      invalidate();
      success(`Password updated for "${updated.username}".`);
    },
    onError: (err: Error) => setResetError(err.message),
  });

  const removeMutation = useMutation({
    mutationFn: (id: number) => deleteCompany(id),
    onSuccess: () => {
      invalidate();
      success("Company and linked credentials removed.");
    },
    onError: (err: Error) => toastError(err.message),
  });

  if (user?.role !== "admin") {
    return (
      <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-6 text-sm text-amber-200">
        Administrator access is required to provision company IDs and credentials.
      </div>
    );
  }

  function beginEdit(company: Company) {
    setEditing(company);
    setName(company.name);
    setCompanyCode(company.company_code);
    setIndustry(company.industry ?? "");
    setContactName(company.contact_name ?? "");
    setContactEmail(company.contact_email);
    if (PRODUCTS.includes(company.product) && company.product !== "Custom") {
      setSelectedProduct(company.product);
      setCustomProduct("");
    } else {
      setSelectedProduct("Custom");
      setCustomProduct(company.product);
    }
    setMaxSensors(String(company.max_sensors));
    setNotes(company.notes ?? "");
    setUsername(company.username);
    setPassword("");
    setRole(company.role);
    setFormError(null);
    setShowForm(true);
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setFormError(null);
    saveMutation.mutate();
  }

  function handleResetSubmit(event: FormEvent) {
    event.preventDefault();
    if (!resetTarget) return;
    setResetError(null);
    resetPasswordMutation.mutate({ company: resetTarget, nextPassword: resetPassword });
  }

  function copyCredentials(item: ProvisionedBanner) {
    const text = `Company: ${item.companyName} (${item.companyCode})\nProduct: ${item.product}\nLogin ID: ${item.username}\nEmail: ${item.email}\nPassword: ${item.password}`;
    void navigator.clipboard?.writeText(text).then(() => {
      success("Credentials copied to clipboard.");
    });
  }

  const companies = companiesQuery.data?.items ?? [];
  const activeCount = companies.filter((c) => c.is_active).length;
  const disabledCount = companies.length - activeCount;
  const distinctProducts = new Set(companies.map((c) => c.product)).size;

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Companies &amp; access</h1>
          <p className="text-sm text-slate-400">
            Provision company accounts, assigned Sentinel products, and login IDs/passwords
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            if (showForm) {
              resetForm();
            } else {
              setBanner(null);
              setShowForm(true);
            }
          }}
          className="rounded-md bg-emerald-500 px-3 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
        >
          {showForm ? "Cancel" : "+ New company ID"}
        </button>
      </header>

      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <SummaryCard label="Companies" value={companies.length} />
        <SummaryCard label="Active" value={activeCount} accent="text-emerald-400" />
        <SummaryCard label="Disabled" value={disabledCount} accent="text-slate-400" />
        <SummaryCard label="Products assigned" value={distinctProducts} accent="text-sky-400" />
      </section>

      {banner && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="font-semibold text-emerald-300">
              Credentials ready for {banner.companyName} ({banner.companyCode})
            </p>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => copyCredentials(banner)}
                className="rounded-md border border-emerald-500/40 px-2.5 py-1 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20"
              >
                Copy details
              </button>
              <button
                type="button"
                onClick={() => setBanner(null)}
                className="rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
              >
                Dismiss
              </button>
            </div>
          </div>
          <div className="mt-2 grid gap-2 font-mono text-xs sm:grid-cols-4">
            <div>
              <span className="text-slate-400">Product: </span>
              <span>{banner.product}</span>
            </div>
            <div>
              <span className="text-slate-400">Login ID: </span>
              <span className="text-white">{banner.username}</span>
            </div>
            <div>
              <span className="text-slate-400">Email: </span>
              <span>{banner.email}</span>
            </div>
            <div>
              <span className="text-slate-400">Password: </span>
              <span className="text-white">{banner.password}</span>
            </div>
          </div>
        </div>
      )}

      {showForm && (
        <form
          onSubmit={handleSubmit}
          className="space-y-4 rounded-lg border border-slate-800 bg-slate-900 p-4"
        >
          <p className="text-sm font-semibold text-slate-200">
            {editing ? `Edit company: ${editing.name}` : "Create company account & credentials"}
          </p>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                Company name
              </label>
              <input
                className={`${inputClass} w-full`}
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
                minLength={2}
                placeholder="Acme Financial Corp"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                Company code / ID
              </label>
              <input
                className={`${inputClass} w-full`}
                value={companyCode}
                onChange={(e) => setCompanyCode(e.target.value)}
                placeholder="ACME-01 (auto if empty)"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                Industry (optional)
              </label>
              <input
                className={`${inputClass} w-full`}
                value={industry}
                onChange={(e) => setIndustry(e.target.value)}
                placeholder="FinTech, Healthcare, SaaS…"
              />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                Contact person (optional)
              </label>
              <input
                className={`${inputClass} w-full`}
                value={contactName}
                onChange={(e) => setContactName(e.target.value)}
                placeholder="Security Lead"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                Contact email
              </label>
              <input
                type="email"
                className={`${inputClass} w-full`}
                value={contactEmail}
                onChange={(e) => setContactEmail(e.target.value)}
                required
                placeholder="soc@company.com"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                Max sensors license
              </label>
              <input
                type="number"
                min={1}
                className={`${inputClass} w-full`}
                value={maxSensors}
                onChange={(e) => setMaxSensors(e.target.value)}
                required
              />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                Assigned product
              </label>
              <select
                className={`${inputClass} w-full`}
                value={selectedProduct}
                onChange={(e) => setSelectedProduct(e.target.value)}
              >
                {PRODUCTS.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>
            {selectedProduct === "Custom" ? (
              <div>
                <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                  Custom product name
                </label>
                <input
                  className={`${inputClass} w-full`}
                  value={customProduct}
                  onChange={(e) => setCustomProduct(e.target.value)}
                  required
                  placeholder="Custom product / bundle name"
                />
              </div>
            ) : (
              <div>
                <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                  Access role
                </label>
                <select
                  className={`${inputClass} w-full`}
                  value={role}
                  onChange={(e) => setRole(e.target.value as "admin" | "analyst" | "viewer")}
                >
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>

          {selectedProduct === "Custom" && (
            <div className="max-w-xs">
              <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                Access role
              </label>
              <select
                className={`${inputClass} w-full`}
                value={role}
                onChange={(e) => setRole(e.target.value as "admin" | "analyst" | "viewer")}
              >
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
          )}

          {!editing && (
            <div className="grid gap-3 rounded-md border border-slate-800 bg-slate-950/60 p-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                  Company login ID (username)
                </label>
                <input
                  className={`${inputClass} w-full`}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                  minLength={3}
                  maxLength={64}
                  placeholder="acme.soc"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
                  Password (min 12 chars)
                </label>
                <div className="flex gap-2">
                  <input
                    className={`${inputClass} min-w-0 flex-1 font-mono`}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                    minLength={12}
                    placeholder="Enter or generate password"
                  />
                  <button
                    type="button"
                    onClick={() => setPassword(generateStrongPassword())}
                    className="shrink-0 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    Generate
                  </button>
                </div>
              </div>
            </div>
          )}

          <div>
            <label className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-400">
              Deployment notes (optional)
            </label>
            <input
              className={`${inputClass} w-full`}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Region, SLA, or onboarding remarks"
            />
          </div>

          <InlineError message={formError ?? ""} />
          <button
            type="submit"
            disabled={saveMutation.isPending}
            className="rounded-md bg-emerald-500 px-3 py-1.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
          >
            {saveMutation.isPending
              ? "Saving…"
              : editing
                ? "Save company changes"
                : "Create company ID & password"}
          </button>
        </form>
      )}

      {resetTarget && (
        <form
          onSubmit={handleResetSubmit}
          className="space-y-3 rounded-lg border border-amber-500/30 bg-slate-900 p-4"
        >
          <div className="flex items-center justify-between">
            <p className="text-sm font-medium text-amber-300">
              Reset password for {resetTarget.name} (Login ID:{" "}
              <span className="font-mono">{resetTarget.username}</span>)
            </p>
            <button
              type="button"
              onClick={() => {
                setResetTarget(null);
                setResetPassword("");
                setResetError(null);
              }}
              className="text-xs text-slate-400 hover:text-slate-200"
            >
              Cancel
            </button>
          </div>
          <div className="flex flex-wrap gap-2">
            <input
              className={`${inputClass} min-w-64 flex-1 font-mono`}
              value={resetPassword}
              onChange={(e) => setResetPassword(e.target.value)}
              required
              minLength={12}
              placeholder="New password (min 12 characters)"
            />
            <button
              type="button"
              onClick={() => setResetPassword(generateStrongPassword())}
              className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
            >
              Generate
            </button>
            <button
              type="submit"
              disabled={resetPasswordMutation.isPending}
              className="rounded-md bg-emerald-500 px-3 py-1.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
            >
              {resetPasswordMutation.isPending ? "Updating…" : "Update password"}
            </button>
          </div>
          <InlineError message={resetError ?? ""} />
        </form>
      )}

      {companiesQuery.isError && (
        <InlineError message={companiesQuery.error?.message ?? "Failed to load companies"} />
      )}

      <section className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-slate-800 text-left text-xs uppercase tracking-wide text-slate-500">
              <th className="px-4 py-3">Company</th>
              <th className="px-4 py-3">Product</th>
              <th className="px-4 py-3">Login ID</th>
              <th className="px-4 py-3">Contact</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
            <tr className="border-b border-slate-800">
              <th colSpan={6} className="px-4 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    className={inputClass}
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search company, code, login ID…"
                    aria-label="Search companies"
                  />
                  <select
                    className={inputClass}
                    value={productFilter}
                    onChange={(e) => setProductFilter(e.target.value)}
                    aria-label="Filter by product"
                  >
                    <option value="">All products</option>
                    {PRODUCTS.filter((p) => p !== "Custom").map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                </div>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {companiesQuery.isLoading && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center">
                  <Spinner />
                </td>
              </tr>
            )}
            {!companiesQuery.isLoading && companies.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  No companies provisioned yet. Click &ldquo;+ New company ID&rdquo; to create
                  company credentials.
                </td>
              </tr>
            )}
            {companies.map((company) => (
              <tr key={company.id} className="hover:bg-slate-800/50">
                <td className="px-4 py-3">
                  <p className="font-medium text-slate-100">{company.name}</p>
                  <p className="text-xs text-slate-500">
                    {company.company_code}
                    {company.industry ? ` · ${company.industry}` : ""}
                  </p>
                </td>
                <td className="px-4 py-3">
                  <p className="text-slate-200">{company.product}</p>
                  <p className="text-xs text-slate-500">up to {company.max_sensors} sensors</p>
                </td>
                <td className="px-4 py-3">
                  <p className="font-mono text-emerald-300">{company.username}</p>
                  <p className="text-xs uppercase text-slate-500">{company.role}</p>
                </td>
                <td className="px-4 py-3">
                  <p className="text-slate-300">{company.contact_name ?? "—"}</p>
                  <p className="text-xs text-slate-500">{company.contact_email}</p>
                </td>
                <td className="px-4 py-3">
                  <span
                    className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium uppercase tracking-wide ring-1 ${
                      company.is_active
                        ? "bg-emerald-500/20 text-emerald-300 ring-emerald-500/40"
                        : "bg-slate-500/20 text-slate-300 ring-slate-500/40"
                    }`}
                  >
                    {company.is_active ? "active" : "disabled"}
                  </span>
                </td>
                <td className="px-4 py-3">
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setResetTarget(company);
                        setResetPassword("");
                        setResetError(null);
                      }}
                      className="rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
                    >
                      Reset password
                    </button>
                    <button
                      type="button"
                      onClick={() => beginEdit(company)}
                      className="rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      onClick={() => toggleActive.mutate(company)}
                      className="rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
                    >
                      {company.is_active ? "Disable" : "Enable"}
                    </button>
                    <button
                      type="button"
                      onClick={() => setRemoveTarget(company)}
                      className="rounded-md border border-red-500/40 px-2 py-1 text-xs text-red-300 hover:bg-red-500/10"
                    >
                      Delete
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <ConfirmDialog
        open={removeTarget !== null}
        title="Delete company account"
        message={
          removeTarget
            ? `Delete "${removeTarget.name}" (${removeTarget.company_code}) and revoke login ID "${removeTarget.username}"?`
            : ""
        }
        confirmLabel="Delete company"
        onConfirm={() => {
          if (removeTarget) removeMutation.mutate(removeTarget.id);
          setRemoveTarget(null);
        }}
        onCancel={() => setRemoveTarget(null)}
      />
    </div>
  );
}

function SummaryCard({
  label,
  value,
  accent = "text-slate-100",
}: {
  label: string;
  value: number;
  accent?: string;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-1 text-2xl font-semibold ${accent}`}>{value}</p>
    </div>
  );
}
