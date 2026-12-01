#!/usr/bin/env python3
"""
A simple Python browser / search utility.
This script demonstrates fetching web pages, parsing search results,
and retrieving specific information such as tomorrow's date and
weather in Moscow for tomorrow.
"""

import requests
from bs4 import BeautifulSoup
from datetime import date, timedelta


def fetch(url, headers=None, timeout=10):
    """Fetch the content of the given URL."""
    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        resp.raise_for_status()
        return resp.text
    except Exception as e:
        print(f"Error fetching {url}: {e}")
        return None


def search_duckduckgo(query, max_results=5):
    """
    Perform a DuckDuckGo search and return a list of (title, url, snippet).
    """
    url = "https://duckduckgo.com/html/"
    params = {"q": query}
    headers = {"User-Agent": "Mozilla/5.0 (compatible; BrowserScript/1.0)"}
    html = fetch(url, headers=headers, timeout=10)
    if not html:
        return []

    soup = BeautifulSoup(html, "html.parser")
    results = []
    for a in soup.select("a.result__a"):
        title = a.get_text()
        link = a["href"]
        # Find snippet
        snippet_el = a.find_next_sibling("a", class_="result__snippet")
        snippet = snippet_el.get_text() if snippet_el else ""
        results.append((title, link, snippet))
        if len(results) >= max_results:
            break
    return results


def get_tomorrow_date():
    """Return tomorrow's date as a string in YYYY-MM-DD format."""
    tomorrow = date.today() + timedelta(days=1)
    return tomorrow.isoformat()


def get_weather_moscow_tomorrow():
    """
    Get a short weather forecast for Moscow for tomorrow using wttr.in.
    Returns a string containing the forecast.
    """
    url = "https://wttr.in/Moscow?format=4"
    html = fetch(url)
    if not html:
        return None
    return html.strip()


def extract_links(html, base_url=None):
    """
    Extract all anchor tags from the provided HTML.
    Returns a list of tuples: (link_text, href).
    If ``base_url`` is provided, relative URLs are resolved to absolute ones.
    """
    soup = BeautifulSoup(html, "html.parser")
    links = []
    for a in soup.find_all("a", href=True):
        text = a.get_text(strip=True)
        href = a["href"]
        if base_url:
            href = requests.compat.urljoin(base_url, href)
        links.append((text, href))
    return links


def navigate(url, depth=1, max_links=5):
    """
    Fetch the given URL and optionally follow a limited number of links.
    ``depth`` controls how many layers of following are performed.
    """
    print(f"\n=== Navigating to {url} ===")
    content = fetch(url)
    if not content:
        print("Could not retrieve page.")
        return

    # Try to extract a title if present.
    soup = BeautifulSoup(content, "html.parser")
    title_tag = soup.find("title")
    title = title_tag.get_text(strip=True) if title_tag else "(no title)"
    print(f"Title: {title}")

    # If depth > 1, follow a few links.
    if depth > 1:
        links = extract_links(content, base_url=url)
        print(f"Found {len(links)} links; following first {min(len(links), max_links)}...")
        for i, (link_text, link_href) in enumerate(links[:max_links]):
            print(f"\n-- Link {i+1}: {link_text} -> {link_href}")
            # Recursive navigation with depth-1
            navigate(link_href, depth=depth-1, max_links=max_links)



def main():
    print("=== Tomorrow's Date ===")
    print(get_tomorrow_date())
    print("\n=== Weather in Moscow Tomorrow ===")
    weather = get_weather_moscow_tomorrow()
    if weather:
        print(weather)
    else:
        print("Could not fetch weather data.")

    print("\n=== Fetch google.com ===")
    google_html = fetch("https://www.google.com")
    if google_html:
        print(google_html[:200])
    else:
        print("Could not fetch google.com")

    print("\n=== DuckDuckGo Search Example: 'погода в Москве завтра' ===")
    results = search_duckduckgo("погода в Москве завтра", max_results=3)
    for title, link, snippet in results:
        print(f"- {title}\n  {link}\n  {snippet}\n")

    if results:
        # Navigate to the first search result to demonstrate link following.
        first_link = results[0][1]
        navigate(first_link, depth=1, max_links=3)


if __name__ == "__main__":
    main()
