package io.github.nyszyedel.securityinspector;

import java.util.List;

/**
 * Whether a page from another origin can send a request with JavaScript.
 *
 * @param origin origin of the page, for example {@code https://shop.example.com}
 * @param headers headers the page sets, for example {@code Authorization}
 * @param allowed whether the browser lets the page send the request and read the response, or {@code null} if it
 *                cannot be told
 * @param explanation what decides, and how to fix it if the request is blocked
 */
public record CorsSimulation(String origin, List<String> headers, Boolean allowed, String explanation) {
}
