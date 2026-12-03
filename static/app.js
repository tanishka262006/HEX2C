(() => {
  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("file-input");
  const selectedFileEl = document.getElementById("selected-file");
  const sampleSelect = document.getElementById("sample-select");
  const mcuSelect = document.getElementById("mcu-select");
  const convertBtn = document.getElementById("convert-btn");
  const progressWrap = document.getElementById("progress-wrap");
  const progressFill = document.getElementById("progress-fill");
  const progressText = document.getElementById("progress-text");
  const errorBox = document.getElementById("error-box");
  const statusPill = document.getElementById("status-pill");
  const summaryPanel = document.getElementById("summary-panel");
  const summaryStats = document.getElementById("summary-stats");
  const peripheralsList = document.getElementById("peripherals-list");
  const limitationsList = document.getElementById("limitations-list");
  const verificationBadge = document.getElementById("verification-badge");
  const codeView = document.getElementById("code-view");
  const copyBtn = document.getElementById("copy-btn");
  const refTabBtn = document.getElementById("ref-tab-btn");
  const ghidraTabBtn = document.getElementById("ghidra-tab-btn");
  const useGhidraEl = document.getElementById("use-ghidra");
  const dlLinks = {
    bin: document.getElementById("dl-bin"),
    asm: document.getElementById("dl-asm"),
    c: document.getElementById("dl-c"),
  };

  let chosenFile = null;
  let activeTab = "c";
  let outputs = { c: "", ghidra: "", asm: "", hex: "", ref: "" };

  function escapeHtml(str) {
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function highlightLine(rawLine, kind) {
    let line = escapeHtml(rawLine);
    if (kind === "c" || kind === "ref" || kind === "ghidra") {
      if (rawLine.trimStart().startsWith("/* [UNCERTAIN]")) {
        return `<span class="tok-unc">${line}</span>`;
      }
      line = line.replace(/(\/\*.*?\[UNCERTAIN\].*?\*\/)/g, '<span class="tok-unc">$1</span>');
      line = line.replace(/(\/\*(?!.*\[UNCERTAIN\]).*?\*\/|\/\/.*$)/g, '<span class="tok-cmt">$1</span>');
      line = line.replace(/(^|\s)(#include|#define)\b/g, '$1<span class="tok-dir">$2</span>');
      line = line.replace(/\b(int|void|uint8_t|uint16_t|int8_t|volatile)\b/g, '<span class="tok-ty">$1</span>');
      line = line.replace(/\b(while|do|if|else|return|goto|for)\b/g, '<span class="tok-kw">$1</span>');
      line = line.replace(/\b(0x[0-9a-fA-F]+|\d+U?)\b/g, '<span class="tok-num">$1</span>');
      line = line.replace(/\b(DDR[BCD]|PORT[A-E]|PIN[BCD]|LAT[A-E]|TRIS[A-E]|UCSR0[ABC]|UBRR0[LH]|UDR0|TIFR[012]|TCCR[012][ABC]?|TIMSK[012]|SREG|WREG|BSR|STATUS|INTCON[23]?|T[012]CON|TMR[012][LH]?|TXSTA|RCSTA|TXREG|RCREG|SPBRG|ADCON[012])\b/g, '<span class="tok-reg">$1</span>');
      return line;
    }
    if (kind === "asm") {
      line = line.replace(/(;.*$)/g, '<span class="tok-cmt">$1</span>');
      line = line.replace(/^([0-9a-fA-F]+:)/, '<span class="tok-num">$1</span>');
      line = line.replace(/\b(r\d{1,2})\b/g, '<span class="tok-reg">$1</span>');
      line = line.replace(/\b(ldi|out|in|eor|add|sub|subi|inc|dec|cpi|cp|brne|breq|rjmp|rcall|jmp|call|ret|reti|lds|sts|sbi|cbi|sbis|sbic|push|pop|movlw|movwf|movff|movf|movlb|clrf|setf|bsf|bcf|btg|btfss|btfsc|bra|goto|bz|bnz|bc|bnc|decf|incf|addwf|subwf|return|retfie|clrwdt)\b/g, '<span class="tok-kw">$1</span>');
      return line;
    }
    // Intel HEX
    return line.replace(/^(:[0-9a-fA-F]{2})([0-9a-fA-F]{4})([0-9a-fA-F]{2})([0-9a-fA-F]*)([0-9a-fA-F]{2})$/,
      '<span class="tok-dir">$1</span><span class="tok-num">$2</span><span class="tok-kw">$3</span>$4<span class="tok-reg">$5</span>');
  }

  function renderCode() {
    const text = outputs[activeTab] || "";
    if (!text) {
      codeView.innerHTML = '<code>// No output for this tab yet.</code>';
      return;
    }
    const lines = text.split(/\r?\n/);
    const html = lines
      .map((line, i) => `<span class="ln">${i + 1}</span>${highlightLine(line, activeTab)}`)
      .join("\n");
    codeView.innerHTML = `<code>${html}</code>`;
  }

  function setStatus(label, cls) {
    statusPill.textContent = label;
    statusPill.className = `pill ${cls}`;
  }

  function setProgress(pct, text) {
    progressWrap.classList.remove("hidden");
    progressFill.style.width = `${pct}%`;
    progressText.textContent = text;
  }

  function setDownloads(jobId) {
    for (const [kind, el] of Object.entries(dlLinks)) {
      if (jobId) {
        el.href = `/api/download/${encodeURIComponent(jobId)}/${kind}`;
        el.classList.remove("disabled");
        el.setAttribute("aria-disabled", "false");
      } else {
        el.href = "#";
        el.classList.add("disabled");
        el.setAttribute("aria-disabled", "true");
      }
    }
    copyBtn.disabled = !jobId;
  }

  function selectFile(file) {
    chosenFile = file;
    sampleSelect.value = "";
    selectedFileEl.textContent = file ? `${file.name} (${file.size} bytes)` : "No file selected";
  }

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files.length) selectFile(fileInput.files[0]);
  });
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files.length) selectFile(e.dataTransfer.files[0]);
  });

  sampleSelect.addEventListener("change", () => {
    if (sampleSelect.value) {
      chosenFile = null;
      fileInput.value = "";
      selectedFileEl.textContent = `Sample: ${sampleSelect.value}`;
    }
  });

  function setActiveTab(tabName) {
    activeTab = tabName;
    document.querySelectorAll(".tab").forEach((b) => {
      const isMatch = b.dataset.tab === tabName;
      b.classList.toggle("active", isMatch);
      b.setAttribute("aria-selected", isMatch ? "true" : "false");
    });
    renderCode();
  }

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
  });

  copyBtn.addEventListener("click", async () => {
    const text = outputs[activeTab] || "";
    if (!text || !navigator.clipboard) return;
    await navigator.clipboard.writeText(text);
    const old = copyBtn.textContent;
    copyBtn.textContent = "Copied";
    setTimeout(() => { copyBtn.textContent = old; }, 1200);
  });

  convertBtn.addEventListener("click", async () => {
    errorBox.classList.add("hidden");
    const mcuId = mcuSelect.value;
    const sampleName = sampleSelect.value;

    if (!chosenFile && !sampleName) {
      errorBox.textContent = "Please upload a .hex file or choose a sample firmware.";
      errorBox.classList.remove("hidden");
      return;
    }

    convertBtn.disabled = true;
    setDownloads(null);
    setStatus("Converting...", "pill-busy");
    setProgress(30, "Validating Intel HEX & converting to binary...");

    try {
      let resp;
      const useGhidra = Boolean(useGhidraEl && useGhidraEl.checked);
      if (chosenFile) {
        const form = new FormData();
        form.append("file", chosenFile);
        form.append("mcu_id", mcuId);
        form.append("use_ghidra", String(useGhidra));
        resp = await fetch("/api/convert", { method: "POST", body: form });
      } else {
        resp = await fetch("/api/convert", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ sample_name: sampleName, mcu_id: mcuId, use_ghidra: useGhidra }),
        });
      }

      setProgress(75, "Disassembling AVR & reconstructing C...");
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || "Conversion failed.");
      }

      outputs = {
        c: data.c_code || "",
        ghidra: data.ghidra_c || "",
        asm: data.asm_text || "",
        hex: data.hex_text || "",
        ref: data.sample_original_c || "",
      };

      if (outputs.ghidra) {
        ghidraTabBtn.classList.remove("hidden");
      } else {
        ghidraTabBtn.classList.add("hidden");
        if (activeTab === "ghidra") setActiveTab("c");
      }

      if (outputs.ref) {
        refTabBtn.classList.remove("hidden");
      } else {
        refTabBtn.classList.add("hidden");
        if (activeTab === "ref") setActiveTab("c");
      }

      renderSummary(data);
      setDownloads(data.job_id);
      setProgress(100, "Conversion complete.");
      setStatus("Complete", "pill-ok");
      renderCode();
    } catch (err) {
      errorBox.textContent = err.message || String(err);
      errorBox.classList.remove("hidden");
      setProgress(0, "Failed.");
      setStatus("Error", "pill-err");
    } finally {
      convertBtn.disabled = false;
    }
  });

  function renderSummary(data) {
    const { hex, disassembly, reconstruction } = data.summary;
    summaryPanel.classList.remove("hidden");

    verificationBadge.textContent = reconstruction.verification_status;
    verificationBadge.className = reconstruction.is_verified
      ? "badge badge-verified"
      : "badge badge-heuristic";

    const rows = [
      ["Address Range", `${hex.min_address} - ${hex.max_address}`],
      ["Program Size", `${hex.total_bytes} B`],
      ["Disassembler", disassembly.backend],
      ["Instructions", `${disassembly.instruction_count}`],
      ["Functions", `${reconstruction.function_count}`],
      ["Loops / Branches", `${reconstruction.loops_detected} / ${reconstruction.branches_detected}`],
      ["Uncertain Ops", `${reconstruction.uncertain_count}`],
    ];
    summaryStats.innerHTML = rows
      .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`)
      .join("");

    peripheralsList.innerHTML = reconstruction.peripherals.length
      ? reconstruction.peripherals
          .map((p) => `<li>${escapeHtml(p.name)} (${escapeHtml(p.category)})</li>`)
          .join("")
      : "<li>None detected</li>";

    const verifyDetails = (data.summary.verification && data.summary.verification.details) || [];
    const notes = [...(data.warnings || []), ...verifyDetails, ...(reconstruction.limitations || [])];
    limitationsList.innerHTML = notes.map((n) => `<li>${escapeHtml(n)}</li>`).join("");
  }
})();

