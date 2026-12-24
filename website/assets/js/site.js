// Scripts of the FastACME documentation site. The pages can be read
// without them. They add the theme button, the menu of narrow screens,
// the search, the marker of the current section, the copy buttons and
// the larger view of screenshots.

(() => {
  "use strict";

  const home = document.querySelector('link[rel="home"]');
  const siteRoot = new URL(home ? home.href : "./", document.baseURI);
  const offline = document.documentElement.hasAttribute("data-offline");

  /** Address of a page of the site, given its path from the root. */
  function pageAddress(path, anchor) {
    const address = new URL(path.replace(/^\//, "") + (offline ? "index.html" : ""), siteRoot);
    if (anchor) address.hash = anchor;
    return address.href;
  }

  // ------------------------------------------------------------------
  // Theme. No stored value means that the page follows the system. The
  // button stores the opposite of the system preference, or removes the
  // stored value when the choice is the system preference again.
  // ------------------------------------------------------------------

  const schemeMeta = document.querySelector('meta[name="color-scheme"]');
  const systemDark = matchMedia("(prefers-color-scheme: dark)");

  function storedScheme() {
    try {
      const value = localStorage.getItem("color-scheme");
      return value === "light" || value === "dark" ? value : null;
    } catch {
      return null;
    }
  }

  function toggleScheme() {
    const system = systemDark.matches ? "dark" : "light";
    const shown = schemeMeta.content === "light" || schemeMeta.content === "dark" ? schemeMeta.content : system;
    const wanted = shown === "dark" ? "light" : "dark";
    const override = wanted === system ? null : wanted;
    try {
      if (override) localStorage.setItem("color-scheme", override);
      else localStorage.removeItem("color-scheme");
    } catch {
      // The choice still applies to this page.
    }
    schemeMeta.content = override ?? "light dark";
  }

  document.getElementById("theme-toggle")?.addEventListener("click", toggleScheme);

  // Another tab changed the choice.
  window.addEventListener("storage", (event) => {
    if (event.key === "color-scheme" || event.key === null) {
      schemeMeta.content = storedScheme() ?? "light dark";
    }
  });

  // ------------------------------------------------------------------
  // Buttons that open and close dialogs name their dialog with the
  // command and commandfor attributes. Browsers without that feature
  // get the same behavior from this listener.
  // ------------------------------------------------------------------

  if (!("commandForElement" in HTMLButtonElement.prototype)) {
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented) return;
      const button = event.target.closest("button[command][commandfor]");
      if (!button) return;
      const target = document.getElementById(button.getAttribute("commandfor"));
      if (!(target instanceof HTMLDialogElement)) return;
      const command = button.getAttribute("command");
      if (command === "show-modal" && !target.open) target.showModal();
      if (command === "close" && target.open) target.close();
    });
  }

  // A click outside a dialog with closedby="any" closes it. This adds
  // that to browsers that do not know the attribute. Escape works
  // everywhere.
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (event, dialog) => {
      const box = dialog.getBoundingClientRect();
      return event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom;
    };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener("pointerdown", (event) => {
        pressedOutside = outside(event, dialog);
      });
      dialog.addEventListener("pointerup", (event) => {
        if (pressedOutside && outside(event, dialog)) dialog.close();
      });
    }
  }

  // ------------------------------------------------------------------
  // Menu of narrow screens
  // ------------------------------------------------------------------

  const drawer = document.getElementById("drawer");
  const drawerOpen = document.getElementById("drawer-open");

  if (drawer && drawerOpen) {
    const scroller = drawer.querySelector(".drawer-scroller");
    const sheet = drawer.querySelector(".drawer-sheet");
    const drawerClose = document.getElementById("drawer-close");

    const openDrawer = async () => {
      drawer.showModal();
      if (!CSS.supports("scroll-initial-target", "nearest")) {
        // Start from the closed position, so that the sheet slides in.
        scroller.scrollTo({ left: scroller.offsetWidth, behavior: "instant" });
        await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
      }
      scroller.scrollTo({ left: 0, behavior: "auto" });
    };

    // The dialog closes when the sheet has left the screen. See the observer.
    const closeDrawer = () => scroller.scrollTo({ left: scroller.offsetWidth, behavior: "auto" });

    const visible = 1 / window.innerWidth;
    new IntersectionObserver(
      (entries) => {
        const entry = entries.at(-1);
        if (entry.intersectionRatio < visible) {
          if (drawer.open) drawer.close();
          drawerOpen.setAttribute("aria-expanded", "false");
        }
        if (entry.intersectionRatio === 1) drawerOpen.setAttribute("aria-expanded", "true");
      },
      { root: drawer, threshold: [visible, 1] },
    ).observe(sheet);

    drawerOpen.addEventListener("click", openDrawer);
    drawerClose.addEventListener("click", closeDrawer);
    drawer.addEventListener("click", (event) => {
      if (!sheet.contains(event.target)) closeDrawer();
    });
    drawer.addEventListener("cancel", (event) => {
      if (event.cancelable) {
        event.preventDefault();
        closeDrawer();
      }
    });

    // The menu belongs to the narrow layout only.
    matchMedia("(min-width: 58.01em)").addEventListener("change", (event) => {
      if (event.matches && drawer.open) drawer.close();
    });

    if (!CSS.supports("animation-timeline: scroll()")) {
      scroller.addEventListener("scroll", () => {
        drawer.style.setProperty("--drawer-backdrop", 1 - scroller.scrollLeft / sheet.offsetWidth);
      });
    }
  }

  // Show the current page in the navigation of a wide screen.
  const sidebar = document.querySelector(".sidebar");
  const currentLink = sidebar?.querySelector('[aria-current="page"]');
  if (currentLink && currentLink.offsetTop > sidebar.clientHeight * 0.7) {
    sidebar.scrollTop = currentLink.offsetTop - sidebar.clientHeight / 2;
  }

  // ------------------------------------------------------------------
  // Search. The index is loaded when the search opens for the first
  // time. It is a script, so that it also loads from a folder.
  // ------------------------------------------------------------------

  const search = document.getElementById("search");
  const searchInput = document.getElementById("search-input");
  const searchResults = document.getElementById("search-results");
  const searchStatus = document.getElementById("search-status");
  let sections = null;
  let indexLoading = null;

  function loadIndex() {
    indexLoading ??= new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = new URL("search-index.js", siteRoot).href;
      script.onload = () => resolve(window.fastacmeSearchIndex);
      script.onerror = () => reject(new Error("The search index did not load."));
      document.head.append(script);
    }).then((data) => {
      sections = data.sections.map(([page, anchor, heading, text], order) => {
        const [path, title, product, weight] = data.pages[page];
        return {
          order,
          weight,
          path,
          anchor,
          title: heading || title,
          where: [data.products[product], heading ? title : ""].filter(Boolean).join(" › "),
          text,
          titleLower: (heading || title).toLowerCase(),
          pageLower: title.toLowerCase(),
          textLower: text.toLowerCase(),
        };
      });
    });
    return indexLoading;
  }

  function findSections(terms) {
    const found = [];
    for (const section of sections) {
      let score = 0;
      for (const term of terms) {
        const inTitle = section.titleLower.indexOf(term);
        const inPage = section.pageLower.indexOf(term);
        const inText = section.textLower.indexOf(term);
        if (inTitle < 0 && inPage < 0 && inText < 0) {
          score = 0;
          break;
        }
        if (inTitle >= 0) {
          const wordStart = inTitle === 0 || /[^a-z0-9]/.test(section.titleLower[inTitle - 1]);
          score += section.titleLower === term ? 40 : wordStart ? 20 : 10;
          if (!section.anchor) score += 10;
        }
        if (inPage >= 0) score += 3;
        if (inText >= 0) score += 2;
      }
      if (score) found.push({ score: score * section.weight, section });
    }
    found.sort((a, b) => b.score - a.score || a.section.order - b.section.order);
    return found.slice(0, 30).map((entry) => entry.section);
  }

  /** Append text to an element, with the search terms marked. */
  function appendMarked(element, text, terms) {
    const lower = text.toLowerCase();
    let position = 0;
    while (position < text.length) {
      let next = -1;
      let length = 0;
      for (const term of terms) {
        const at = lower.indexOf(term, position);
        if (at >= 0 && (next < 0 || at < next)) {
          next = at;
          length = term.length;
        }
      }
      if (next < 0) break;
      element.append(text.slice(position, next));
      const mark = document.createElement("mark");
      mark.textContent = text.slice(next, next + length);
      element.append(mark);
      position = next + length;
    }
    element.append(text.slice(position));
  }

  function excerpt(section, terms) {
    const text = section.text;
    let first = -1;
    for (const term of terms) {
      const at = section.textLower.indexOf(term);
      if (at >= 0 && (first < 0 || at < first)) first = at;
    }
    if (first < 0) return text.length > 150 ? `${text.slice(0, 150).trimEnd()}…` : text;
    let start = Math.max(0, first - 60);
    if (start > 0) {
      const space = text.indexOf(" ", start);
      if (space >= 0 && space < first) start = space + 1;
    }
    const end = Math.min(text.length, start + 170);
    return (start > 0 ? "…" : "") + text.slice(start, end).trimEnd() + (end < text.length ? "…" : "");
  }

  function showResults() {
    const terms = searchInput.value.toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
    if (!terms.length || !sections) {
      searchResults.replaceChildren();
      searchStatus.textContent = "";
      return;
    }
    const found = findSections(terms);
    searchResults.replaceChildren(
      ...found.map((section) => {
        const link = document.createElement("a");
        link.href = pageAddress(section.path, section.anchor);
        const title = document.createElement("span");
        title.className = "result-title";
        appendMarked(title, section.title, terms);
        link.append(title);
        if (section.where) {
          const where = document.createElement("span");
          where.className = "result-where";
          where.textContent = section.where;
          link.append(where);
        }
        if (section.text) {
          const text = document.createElement("span");
          text.className = "result-text";
          appendMarked(text, excerpt(section, terms), terms);
          link.append(text);
        }
        const item = document.createElement("li");
        item.append(link);
        return item;
      }),
    );
    searchResults.scrollTop = 0;
    searchStatus.textContent =
      found.length === 0 ? "No results. Try fewer or shorter words." : found.length === 1 ? "1 result" : `${found.length} results`;
  }

  if (search && searchInput) {
    searchInput.addEventListener("focus", () => {
      loadIndex().then(showResults, (error) => {
        searchStatus.textContent = error.message;
      });
    });
    searchInput.addEventListener("input", () => {
      if (sections) showResults();
    });

    // A link to a section of the page that is open does not load a page.
    searchResults.addEventListener("click", (event) => {
      if (event.target.closest("a")) search.close();
    });

    search.addEventListener("keydown", (event) => {
      const links = [...searchResults.querySelectorAll("a")];
      const at = links.indexOf(document.activeElement);
      if (event.key === "ArrowDown" && links.length) {
        event.preventDefault();
        links[Math.min(at + 1, links.length - 1)].focus();
      } else if (event.key === "ArrowUp" && at >= 0) {
        event.preventDefault();
        if (at === 0) searchInput.focus();
        else links[at - 1].focus();
      } else if (event.key === "Enter" && document.activeElement === searchInput && links.length) {
        event.preventDefault();
        links[0].click();
      }
    });

    const apple = /Mac|iPhone|iPad/.test(navigator.userAgentData?.platform ?? navigator.platform ?? "");
    for (const button of document.querySelectorAll('button[commandfor="search"][command="show-modal"]')) {
      button.setAttribute("aria-keyshortcuts", apple ? "Meta+K" : "Control+K");
      const key = button.querySelector("kbd");
      if (key) key.textContent = apple ? "⌘K" : "Ctrl K";
    }

    document.addEventListener("keydown", (event) => {
      if (event.key.toLowerCase() !== "k" || !(apple ? event.metaKey : event.ctrlKey) || event.altKey || event.shiftKey) return;
      event.preventDefault();
      if (search.open) {
        searchInput.focus();
        return;
      }
      if (document.querySelector("dialog:modal")) return;
      search.showModal();
      searchInput.select();
    });
  }

  // ------------------------------------------------------------------
  // Marker of the current section in "On this page". Browsers with
  // scroll-target-group mark the link in CSS, and the script only sets
  // aria-current. Other browsers get both from an observer.
  // ------------------------------------------------------------------

  const spy = document.querySelector(".toc-spy");
  if (spy) {
    const links = [...spy.querySelectorAll("a")];
    if (CSS.supports("scroll-target-group: auto")) {
      const sync = () => {
        const current = spy.querySelector("a:target-current");
        for (const link of links) link.setAttribute("aria-current", link === current ? "true" : "false");
      };
      sync();
      document.addEventListener("scrollend", sync);
    } else {
      const headings = links.map((link) => document.getElementById(decodeURIComponent(link.hash.slice(1)))).filter(Boolean);
      const mark = () => {
        // The current section is the last one that starts above the upper part of the window.
        const line = window.innerHeight * 0.3;
        let current = null;
        for (const heading of headings) {
          if (heading.getBoundingClientRect().top <= line) current = heading;
        }
        if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) current = headings.at(-1);
        for (const link of links) {
          const active = current !== null && decodeURIComponent(link.hash.slice(1)) === current.id;
          link.classList.toggle("target-current", active);
          link.setAttribute("aria-current", active ? "true" : "false");
        }
      };
      const observer = new IntersectionObserver(mark, { rootMargin: "0px 0px -70% 0px", threshold: [0, 1] });
      for (const heading of headings) observer.observe(heading);
      mark();
    }
  }

  // ------------------------------------------------------------------
  // Copy buttons of code blocks
  // ------------------------------------------------------------------

  const copyTimers = new WeakMap();

  function reportCopy(button, copied) {
    const tip = button.nextElementSibling;
    clearTimeout(copyTimers.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    tip.textContent = "";
    void button.offsetWidth;
    button.setAttribute(copied ? "data-copied" : "data-failed", "");
    requestAnimationFrame(() => {
      tip.textContent = copied ? "Copied" : "Copy failed";
    });
    copyTimers.set(
      button,
      setTimeout(() => {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        tip.textContent = "";
      }, 2000),
    );
  }

  async function copyText(button, target) {
    const text = target.innerText.trim();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      reportCopy(button, true);
    } catch {
      reportCopy(button, false);
    }
  }

  // Command events do not bubble, so the listener captures them.
  document.addEventListener(
    "command",
    (event) => {
      if (event.command === "--copy") copyText(event.source, event.target);
    },
    true,
  );

  if (!("CommandEvent" in window)) {
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented) return;
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const target = document.getElementById(button.getAttribute("commandfor"));
      if (target) copyText(button, target);
    });
  }

  // ------------------------------------------------------------------
  // Screenshots open in full size
  // ------------------------------------------------------------------

  const lightbox = document.getElementById("lightbox");
  if (lightbox) {
    const image = document.getElementById("lightbox-image");
    const caption = document.getElementById("lightbox-caption");
    document.addEventListener("click", (event) => {
      const shot = event.target.closest("a.shot");
      if (!shot || event.defaultPrevented || event.button !== 0) return;
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      // A screenshot can have a light and a dark version. Show the one in view.
      const shown = [...shot.querySelectorAll("img")].find((candidate) => candidate.offsetParent !== null);
      if (!shown) return;
      event.preventDefault();
      // `src` names the image in full size. `currentSrc` can be a smaller one.
      image.src = shown.src;
      image.alt = shown.alt;
      caption.textContent = shown.alt;
      lightbox.showModal();
    });
    image.addEventListener("click", () => lightbox.close());
    lightbox.addEventListener("close", () => image.removeAttribute("src"));
  }

  // ------------------------------------------------------------------
  // A wide table scrolls inside its frame. The frame takes keyboard
  // focus while it scrolls, so that the arrow keys can move it.
  // ------------------------------------------------------------------

  const frames = document.querySelectorAll(".table-wrap");
  if (frames.length && "ResizeObserver" in window) {
    const observer = new ResizeObserver((entries) => {
      for (const { target } of entries) {
        if (target.scrollWidth > target.clientWidth + 1) {
          target.tabIndex = 0;
          target.setAttribute("role", "region");
          target.setAttribute("aria-label", "Table");
        } else {
          target.removeAttribute("tabindex");
          target.removeAttribute("role");
          target.removeAttribute("aria-label");
        }
      }
    });
    for (const frame of frames) observer.observe(frame);
  }
})();
