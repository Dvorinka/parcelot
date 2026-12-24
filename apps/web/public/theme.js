const theme = localStorage.getItem("hexu-theme") === "paper" ? "paper" : "ink";
document.documentElement.dataset.theme = theme;
const meta = document.querySelector('meta[name="theme-color"]');
if (meta) meta.setAttribute("content", theme === "ink" ? "#1c1e22" : "#d8dadf");
