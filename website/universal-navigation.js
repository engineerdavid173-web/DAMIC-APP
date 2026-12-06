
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

        if (url.origin === location.origin &&
            url.href !== location.href) {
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

  // Also remember product-details links.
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

  if (filename === HOME || filename === "index.html") return;

  if (!document.getElementById("damic-universal-back")) {
    const style = document.createElement("style");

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
    `;

    document.head.appendChild(style);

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
})();
