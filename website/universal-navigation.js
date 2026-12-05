
(() => {
  "use strict";

  const HOME = "home.html";
  const PRODUCT = "product-details.html";
  const RETURN_KEY = "damic_original_shop_page";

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

  function getReturnPage() {
    const saved = sessionStorage.getItem(RETURN_KEY);

    if (saved) {
      try {
        const url = new URL(saved);
        if (url.origin === location.origin &&
            url.href !== location.href) {
          return url.href;
        }
      } catch (_) {}
    }

    return null;
  }

  // Remember the exact shop page before opening Product Details.
  document.addEventListener("click", event => {
    const link = event.target.closest("a[href]");
    if (!link) return;

    try {
      const destination = new URL(link.href, location.href);

      if (destination.pathname.endsWith("/" + PRODUCT)) {
        sessionStorage.setItem(RETURN_KEY, location.href);
      }
    } catch (_) {}
  }, true);

  // Do not add a back button to the homepage.
  if (filename === HOME || filename === "index.html") return;

  // Create a consistent navigation button.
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

      if (
        document.referrer &&
        new URL(document.referrer).origin === location.origin
      ) {
        history.back();
      } else {
        location.assign(getParentPage());
      }
    });

    document.body.appendChild(button);
  }
})();
