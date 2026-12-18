export function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

export function toast(message, kind = "info") {
  let region = document.querySelector(".toast-region");
  if (!region) {
    region = el("div", undefined, "toast-region");
    region.setAttribute("aria-live", "polite");
    document.body.append(region);
  }
  const item = el("div", message, `toast ${kind === "error" ? "error" : ""}`);
  item.setAttribute("role", kind === "error" ? "alert" : "status");
  region.append(item);
  setTimeout(() => item.remove(), 5000);
}

export function loading(label = "Loading...") {
  return el("div", label, "loading");
}

export function empty(label = "No items found.") {
  return el("div", label, "empty");
}

export function errorState(message) {
  return el("div", message, "error-state");
}

export function effectBadge(effect) {
  const key = String(effect).toLowerCase();
  const icons = { allow: "✓", redact: "◆", deny: "×", escalate: "!" };
  const badge = el("span", `${icons[key] || "•"} ${effect}`, `badge ${key}`);
  badge.setAttribute("aria-label", `${effect} effect`);
  return badge;
}

export function stateBadge(state) {
  const badge = el("span", state, "badge neutral");
  badge.setAttribute("aria-label", `Policy state ${state}`);
  return badge;
}

export function modal(title, body, actions = []) {
  const backdrop = el("div", undefined, "modal-backdrop");
  backdrop.setAttribute("role", "presentation");
  const dialog = el("section", undefined, "modal");
  dialog.setAttribute("role", "dialog");
  dialog.setAttribute("aria-modal", "true");
  dialog.setAttribute("aria-label", title);
  const header = el("header");
  header.append(el("h2", title));
  const close = el("button", "Close", "secondary");
  close.setAttribute("aria-label", `Close ${title}`);
  header.append(close);
  const content = el("div", undefined, "modal-body");
  content.append(body);
  const footer = el("footer");
  for (const action of actions) footer.append(action);
  dialog.append(header, content, footer);
  backdrop.append(dialog);
  const closeModal = () => backdrop.remove();
  close.addEventListener("click", closeModal);
  backdrop.addEventListener("click", event => {
    if (event.target === backdrop) closeModal();
  });
  document.addEventListener("keydown", function escape(event) {
    if (event.key === "Escape") {
      closeModal();
      document.removeEventListener("keydown", escape);
    }
  });
  document.body.append(backdrop);
  close.focus();
  return { backdrop, close: closeModal };
}

export function confirmDialog(title, message, confirmLabel = "Confirm") {
  return new Promise(resolve => {
    let accepted = false;
    const cancel = el("button", "Cancel", "secondary");
    const confirm = el("button", confirmLabel);
    const text = el("p", message);
    const dialog = modal(title, text, [cancel, confirm]);
    cancel.addEventListener("click", () => {
      dialog.close();
      resolve(false);
    });
    confirm.addEventListener("click", () => {
      accepted = true;
      dialog.close();
      resolve(true);
    });
    dialog.backdrop.addEventListener("close", () => {
      if (!accepted) resolve(false);
    });
  });
}

export function tabs(items, activeKey, onChange) {
  const nav = el("div", undefined, "tabs");
  nav.setAttribute("role", "tablist");
  for (const item of items) {
    const button = el("button", item.label, `tab ${item.key === activeKey ? "active" : ""}`);
    button.type = "button";
    button.setAttribute("role", "tab");
    button.setAttribute("aria-selected", item.key === activeKey ? "true" : "false");
    button.addEventListener("click", () => onChange(item.key));
    nav.append(button);
  }
  return nav;
}

export function dataTable({ columns, rows, sortKey, sortDirection = "asc", onSort, emptyText }) {
  const wrapper = el("div", undefined, "table-wrap");
  const table = el("table");
  table.setAttribute("aria-label", "Data table");
  const head = el("thead");
  const headRow = el("tr");
  for (const column of columns) {
    const th = el("th");
    th.scope = "col";
    if (column.sortable !== false) {
      const button = el("button", column.label);
      button.type = "button";
      button.setAttribute("aria-sort", column.key === sortKey ? (sortDirection === "asc" ? "ascending" : "descending") : "none");
      button.addEventListener("click", () => onSort?.(column.key));
      th.append(button);
    } else th.textContent = column.label;
    headRow.append(th);
  }
  head.append(headRow);
  table.append(head);
  const body = el("tbody");
  if (!rows.length) {
    const tr = el("tr");
    const td = el("td", emptyText || "No items found.");
    td.colSpan = columns.length;
    tr.append(td);
    body.append(tr);
  } else {
    for (const row of rows) {
      const tr = el("tr");
      for (const column of columns) {
        const td = el("td");
        const value = column.render ? column.render(row) : row[column.key];
        td.append(value instanceof Node ? value : document.createTextNode(value == null ? "—" : String(value)));
        tr.append(td);
      }
      body.append(tr);
    }
  }
  table.append(body);
  wrapper.append(table);
  return wrapper;
}

export function pager({ offset, limit, total, onPage }) {
  const node = el("div", undefined, "pager");
  const previous = el("button", "Previous", "secondary");
  previous.disabled = offset === 0;
  previous.addEventListener("click", () => onPage(Math.max(0, offset - limit)));
  const next = el("button", "Next", "secondary");
  next.disabled = offset + limit >= total;
  next.addEventListener("click", () => onPage(offset + limit));
  node.append(previous, el("span", `${offset + 1}-${Math.min(offset + limit, total)} of ${total}`, "muted"), next);
  return node;
}

export function diffViewer(diff) {
  const root = el("div");
  if (diff.changed && Object.keys(diff.changed).length) {
    root.append(el("h3", "Changed rules"));
    const list = el("ul");
    for (const [ruleId, fields] of Object.entries(diff.changed)) {
      const item = el("li", `${ruleId}: ${Object.keys(fields).join(", ")}`, "");
      list.append(item);
    }
    root.append(list);
  }
  const summary = el("p");
  summary.append(
    el("strong", `Added: ${diff.added?.length || 0} `),
    el("strong", `Removed: ${diff.removed?.length || 0} `),
    el("strong", `Changed: ${Object.keys(diff.changed || {}).length}`),
  );
  root.append(summary);
  root.append(el("pre", diff.unified_diff || "(No unified diff)", "diff-view"));
  return root;
}

export function jsonViewer(value) {
  return el("pre", JSON.stringify(value, null, 2), "json-view");
}
