
(() => {
  "use strict";

  const HOME = "home.html";
  const PRODUCT = "product-details.html";
  const RETURN_KEY = "damic_original_shop_page";
  const SELECTED_KEY = "damicSelectedProduct";

  const categoryRoots = {
    electronics: "electronics-shop.html",
    fashion: "fashion.html",
    groceries: "groceries.html",
    "home-living": "home-living.html",
    beauty: "beauty.html",
    sports: "sports.html",
    land: "land.html",
    cars: "cars.html",
    houses: "houses.html"
  };

  const parentRules = [
    [/^(laptops|phones|lighting|speakers|televisions|cameras|headphones)-shop/, "electronics"],
    [/^(mens-clothing|womens-dresses|shoes|watches|bags|caps)-shop/, "fashion"],
    [/^(kitchen|furniture|home-decor|bedding|storage)-shop/, "home-living"],
    [/^(gym-accessories|fitness|football|basketball|sports-clothing|sports-shoes|sports)-shop/, "sports"],
    [/^(agricultural-land|industrial-land|residential-land|commercial-land|waterfront-land|plots)-shop/, "land"],
    [/^(motorcycles|pickup-trucks|sedans|suvs|trucks|vans)-shop/, "cars"],
    [/^(apartments|bungalows|duplexes|hostels|hotels|lodges|mansions|offices|rental-houses|townhouses|villas|warehouses|boarding-houses|guest-houses)-shop/, "houses"],
    [/^beauty-shop/, "beauty"]
  ];

  const filename = location.pathname.split("/").pop().toLowerCase();

  function getParentPage() {
    for (const [pattern, category] of parentRules) {
      if (pattern.test(filename)) {
        return categoryRoots[category];
      }
    }
    return HOME;
  }

  function getSavedProductReturnPage() {
    try {
      const product = JSON.parse(
        localStorage.getItem(SELECTED_KEY) || "null"
      );

      if (product && product.returnPage) {
        const url = new URL(product.returnPage, location.href);

        if (url.origin === location.origin) {
          return url.href;
        }
      }
    } catch (error) {
      console.warn("Could not read saved product return page.", error);
    }

    return null;
  }

  function getReturnPage() {
    if (filename === PRODUCT) {
      const productReturn = getSavedProductReturnPage();

      if (productReturn) return productReturn;
    }

    const saved = sessionStorage.getItem(RETURN_KEY);

    if (saved) {
      try {
        const url = new URL(saved);

        if (
          url.origin === location.origin &&
          url.href !== location.href
        ) {
          return url.href;
        }
      } catch (error) {}
    }

    return null;
  }

  // Remember the current shop page.
  if (filename.endsWith("-shop.html")) {
    sessionStorage.setItem(RETURN_KEY, location.href);
  }

  // Remember the original shop page before opening product details.
  document.addEventListener("click", event => {
    const link = event.target.closest("a[href]");
    if (!link) return;

    try {
      const destination = new URL(link.href, location.href);

      if (destination.pathname.endsWith("/" + PRODUCT)) {
        sessionStorage.setItem(RETURN_KEY, location.href);
      }
    } catch (error) {}
  }, true);

  function getAccountType() {
    const adminToken =
      sessionStorage.getItem("damic_admin_token");

    const customerToken =
      localStorage.getItem("damic_customer_token") ||
      sessionStorage.getItem("damic_customer_token");

    if (adminToken) return "admin";
    if (customerToken) return "customer";

    return null;
  }

  function logout() {
    const accountType = getAccountType();

    if (accountType === "admin") {
      sessionStorage.removeItem("damic_admin_token");
      location.assign("admin.html");
      return;
    }

    if (accountType === "customer") {
      localStorage.removeItem("damic_customer_token");
      sessionStorage.removeItem("damic_customer_token");

      location.assign("login.html");
      return;
    }

    location.assign("login-options.html");
  }

  // Remove only Logout controls located in the header.
  function removeHeaderLogout() {
    const headerAreas = document.querySelectorAll(
      "header, #header, .header, .navbar, .topbar, [role='banner']"
    );

    headerAreas.forEach(area => {
      const controls = area.querySelectorAll(
        "a, button, [role='button']"
      );

      controls.forEach(control => {
        const label = (
          control.innerText ||
          control.textContent ||
          ""
        ).trim().replace(/\s+/g, " ").toLowerCase();

        if (label === "logout" || label === "log out") {
          control.remove();
        }
      });
    });
  }

  function addNavigationStyles() {
    if (document.getElementById("damic-global-navigation-style")) {
      return;
    }

    const style = document.createElement("style");
    style.id = "damic-global-navigation-style";

    style.textContent = `
      #damic-universal-back {
        position: fixed;
        top: 14px;
        left: 14px;
        z-index: 999999;
        padding: 11px 18px;
        border: 1px solid #c9a227;
        border-radius: 25px;
        background: #064e3b;
        color: white;
        font-size: 14px;
        font-weight: bold;
        cursor: pointer;
        box-shadow: 0 3px 12px #0004;
      }

      #damic-global-footer {
        width: 100%;
        margin-top: 35px;
        padding: 25px 15px;
        background: #064e3b;
        color: white;
        text-align: center;
        font-family: Arial, sans-serif;
        position: relative;
        z-index: 1000;
      }

      #damic-global-footer .damic-footer-title {
        font-size: 20px;
        font-weight: bold;
        margin-bottom: 15px;
        color: white;
      }

      #damic-global-footer .damic-footer-links {
        display: flex;
        flex-wrap: wrap;
        justify-content: center;
        align-items: center;
        gap: 10px;
        max-width: 900px;
        margin: auto;
      }

      #damic-global-footer a,
      #damic-global-footer button {
        display: inline-block;
        padding: 11px 15px;
        border: 1px solid #c9a227;
        border-radius: 22px;
        background: transparent;
        color: white;
        font-size: 13px;
        font-weight: bold;
        text-decoration: none;
        cursor: pointer;
      }

      #damic-global-footer a:hover,
      #damic-global-footer button:hover {
        background: #147a38;
      }

      #damic-global-footer .damic-footer-copy {
        margin-top: 18px;
        color: #d7e8df;
        font-size: 12px;
      }

      @media (max-width: 480px) {
        #damic-global-footer {
          padding: 22px 10px;
        }

        #damic-global-footer .damic-footer-links {
          gap: 8px;
        }

        #damic-global-footer a,
        #damic-global-footer button {
          padding: 10px 12px;
          font-size: 12px;
        }
      }
    `;

    document.head.appendChild(style);
  }

  function addBackButton() {
    if (
      filename === HOME ||
      filename === "index.html" ||
      document.getElementById("damic-universal-back")
    ) {
      return;
    }

    const button = document.createElement("button");
    button.id = "damic-universal-back";
    button.type = "button";
    button.textContent = "← Back";

    button.addEventListener("click", () => {
      if (filename === PRODUCT) {
        const original = getReturnPage();

        if (original) {
          sessionStorage.removeItem(RETURN_KEY);
          location.assign(original);
          return;
        }
      }

      if (document.referrer) {
        try {
          if (new URL(document.referrer).origin === location.origin) {
            history.back();
            return;
          }
        } catch (error) {}
      }

      location.assign(getParentPage());
    });

    document.body.appendChild(button);
  }

  function addGlobalFooter() {
    if (document.getElementById("damic-global-footer")) {
      return;
    }

    const footer = document.createElement("footer");
    footer.id = "damic-global-footer";

    const accountType = getAccountType();

    let settingsLink = "login-options.html";
    let settingsText = "Account Settings";

    if (accountType === "admin") {
      settingsLink = "admin-account-settings.html";
    } else if (accountType === "customer") {
      settingsLink = "account-settings.html";
    }

    footer.innerHTML = `
      <div class="damic-footer-title">DAMIC APP</div>

      <nav class="damic-footer-links" aria-label="Footer navigation">

        <a href="forgot-password.html">Customer Forgot Password</a>

        <a href="admin-forgot-password.html">Administrator Forgot Password</a>

        <a href="${settingsLink}">${settingsText}</a>

        <button type="button" id="damic-footer-logout">
          Logout
        </button>

      </nav>

      <div class="damic-footer-copy">
        © ${new Date().getFullYear()} DAMIC APP. All rights reserved.
      </div>
    `;

    document.body.appendChild(footer);

    document
      .getElementById("damic-footer-logout")
      .addEventListener("click", logout);
  }

  function initializeNavigation() {
    addNavigationStyles();
    addBackButton();
    addGlobalFooter();
    removeHeaderLogout();

    // Also remove header Logout if another script adds it later.
    if (document.body && !window.damicHeaderLogoutObserver) {
      window.damicHeaderLogoutObserver = new MutationObserver(() => {
        removeHeaderLogout();
      });

      window.damicHeaderLogoutObserver.observe(document.body, {
        childList: true,
        subtree: true
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener(
      "DOMContentLoaded",
      initializeNavigation
    );
  } else {
    initializeNavigation();
  }

})();
