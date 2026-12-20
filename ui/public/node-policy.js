(function () {
  "use strict";
  var box = document.getElementById("node-published");
  if (!box) return;
  function note(text) {
    box.textContent = "";
    var p = document.createElement("p");
    p.className = "appendix-live-note";
    p.textContent = text;
    box.appendChild(p);
  }
  function hasAny(o) {
    if (!o || typeof o !== "object") return false;
    return ["name", "operator", "contact", "jurisdiction", "logging", "extraPolicy", "policyUrl", "transparencyUrl", "updatedAt"].some(function (k) {
      return typeof o[k] === "string" && o[k].trim() !== "";
    });
  }
  function addRow(dl, label, value, makeNode) {
    var dt = document.createElement("dt");
    dt.textContent = label;
    var dd = document.createElement("dd");
    if (makeNode) dd.appendChild(makeNode(value));
    else dd.textContent = value;
    dl.appendChild(dt);
    dl.appendChild(dd);
  }
  function linkOrText(value) {
    if (/^https?:\/\//i.test(value)) {
      var a = document.createElement("a");
      a.className = "inline-link";
      a.href = value;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = value;
      return a;
    }
    var span = document.createElement("span");
    span.textContent = value;
    return span;
  }
  function shortHex(hex, head, tail) {
    var s = String(hex || "");
    if (s.length <= head + tail + 1) return s;
    return s.slice(0, head) + "…" + s.slice(s.length - tail);
  }
  fetch("./kamelio-node.json", { cache: "no-store" })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (j) {
      if (!j || typeof j !== "object" || j.kamelio !== 1) {
        note("このページはノードから配信されていないため、ノード個別情報を取得できませんでした。");
        return;
      }
      var info = (j.operatorInfo && typeof j.operatorInfo === "object") ? j.operatorInfo : null;
      box.textContent = "";
      var dl = document.createElement("dl");
      addRow(dl, "公開アドレス", j.advertise || "未告知");
      if (j.operator) {
        addRow(dl, "運営者アカウント ID", shortHex(j.operator, 16, 8), function (v) {
          var c = document.createElement("code");
          c.textContent = v;
          return c;
        });
      }
      if (j.registerPow) addRow(dl, "登録 PoW", String(j.registerPow) + " bits");
      if (info && hasAny(info)) {
        if (info.name) addRow(dl, "ノード名", info.name);
        if (info.operator) addRow(dl, "運営者", info.operator);
        if (info.contact) addRow(dl, "お問い合わせ窓口", info.contact, linkOrText);
        if (info.jurisdiction) addRow(dl, "準拠法・管轄", info.jurisdiction);
        if (info.logging) addRow(dl, "ログの有無・保存期間", info.logging);
        if (info.extraPolicy) addRow(dl, "追加の配信拒否基準", info.extraPolicy);
        if (info.policyUrl) addRow(dl, "運営規約 URL", info.policyUrl, linkOrText);
        if (info.transparencyUrl) addRow(dl, "透明性レポート", info.transparencyUrl, linkOrText);
        if (info.updatedAt) addRow(dl, "最終更新日", info.updatedAt);
      }
      box.appendChild(dl);
      if (!info || !hasAny(info)) {
        var p = document.createElement("p");
        p.className = "appendix-live-note";
        p.style.marginTop = "10px";
        p.textContent = "このノードの個別情報（運営者・窓口・追加ルールなど）はまだ登録されていません。";
        box.appendChild(p);
      }
    })
    .catch(function () {
      note("このノードの個別情報を取得できませんでした。");
    });
})();
