import Foundation
import Security

// MARK: - MCP Protocol Types

struct MCPRequest: Codable {
    let jsonrpc: String
    let id: AnyCodableValue?
    let method: String
    let params: [String: AnyCodableValue]?
}

struct MCPResponse: Codable {
    let jsonrpc: String
    let id: AnyCodableValue?
    let result: AnyCodableValue?
    let error: MCPError?

    init(id: AnyCodableValue?, result: AnyCodableValue) {
        self.jsonrpc = "2.0"
        self.id = id
        self.result = result
        self.error = nil
    }

    init(id: AnyCodableValue?, error: MCPError) {
        self.jsonrpc = "2.0"
        self.id = id
        self.result = nil
        self.error = error
    }
}

struct MCPError: Codable {
    let code: Int
    let message: String
}

// MARK: - AnyCodableValue for flexible JSON

enum AnyCodableValue: Codable, Sendable {
    case string(String)
    case int(Int)
    case double(Double)
    case bool(Bool)
    case object([String: AnyCodableValue])
    case array([AnyCodableValue])
    case null

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let v = try? container.decode(String.self) { self = .string(v) }
        else if let v = try? container.decode(Int.self) { self = .int(v) }
        else if let v = try? container.decode(Double.self) { self = .double(v) }
        else if let v = try? container.decode(Bool.self) { self = .bool(v) }
        else if let v = try? container.decode([String: AnyCodableValue].self) { self = .object(v) }
        else if let v = try? container.decode([AnyCodableValue].self) { self = .array(v) }
        else { self = .null }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let v): try container.encode(v)
        case .int(let v): try container.encode(v)
        case .double(let v): try container.encode(v)
        case .bool(let v): try container.encode(v)
        case .object(let v): try container.encode(v)
        case .array(let v): try container.encode(v)
        case .null: try container.encodeNil()
        }
    }

    var stringValue: String? {
        if case .string(let v) = self { return v }
        return nil
    }
}

// MARK: - Keychain Access

enum KeyError: Error, CustomStringConvertible {
    case notFound(String)
    case authFailed
    case keychainError(OSStatus)

    var description: String {
        switch self {
        case .notFound(let msg): msg
        case .authFailed: "Authentication cancelled"
        case .keychainError(let status): "Failed to read key from Keychain (status: \(status))"
        }
    }
}

let keychainService = "dev.olana.vibekeys"

/// List all key metadata stored by VibeKeys (no secret values)
func listKeys() -> [[String: String]] {
    guard let data = UserDefaults(suiteName: keychainService)?.data(forKey: "dev.olana.vibekeys.keys"),
          let entries = try? JSONDecoder().decode([StoredKeyEntry].self, from: data) else {
        return []
    }
    return entries.map { entry in
        var dict: [String: String] = [
            "service": entry.serviceId,
            "name": entry.name,
        ]
        if entry.environment != "none" {
            dict["environment"] = entry.environment
        }
        return dict
    }
}

struct StoredKeyEntry: Codable {
    let id: String
    let serviceId: String
    let name: String
    let environment: String
    let createdAt: Date

    var keychainKey: String {
        "dev.olana.vibekeys.\(id)"
    }
}

/// Read a key value from Keychain (triggers biometric prompt)
func getKey(service: String, environment: String?) -> Result<String, KeyError> {
    guard let data = UserDefaults(suiteName: keychainService)?.data(forKey: "dev.olana.vibekeys.keys"),
          let entries = try? JSONDecoder().decode([StoredKeyEntry].self, from: data) else {
        return .failure(.notFound("No keys found"))
    }

    let matches = entries.filter { entry in
        entry.serviceId.lowercased() == service.lowercased() &&
        (environment == nil || entry.environment.lowercased() == environment?.lowercased())
    }

    guard let entry = matches.first else {
        let envStr = environment.map { " (\($0))" } ?? ""
        return .failure(.notFound("No key found for service '\(service)'\(envStr)"))
    }

    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: keychainService,
        kSecAttrAccount as String: entry.keychainKey,
        kSecReturnData as String: true,
    ]

    var result: AnyObject?
    let status = SecItemCopyMatching(query as CFDictionary, &result)

    guard status == errSecSuccess,
          let data = result as? Data,
          let value = String(data: data, encoding: .utf8) else {
        if status == errSecAuthFailed || status == errSecUserCanceled {
            return .failure(.authFailed)
        }
        return .failure(.keychainError(status))
    }

    return .success(value)
}

// MARK: - MCP Server

let serverInfo: [String: AnyCodableValue] = [
    "name": .string("vibekeys"),
    "version": .string("0.1.0"),
]

let tools: [AnyCodableValue] = [
    .object([
        "name": .string("list_keys"),
        "description": .string("List all stored API keys (names and services only, no secret values)"),
        "inputSchema": .object([
            "type": .string("object"),
            "properties": .object([:]),
        ]),
    ]),
    .object([
        "name": .string("get_key"),
        "description": .string("Get an API key value by service name. Requires biometric authentication."),
        "inputSchema": .object([
            "type": .string("object"),
            "properties": .object([
                "service": .object([
                    "type": .string("string"),
                    "description": .string("Service name (e.g. stripe, anthropic, supabase, openai)"),
                ]),
                "environment": .object([
                    "type": .string("string"),
                    "description": .string("Environment: test or live (optional)"),
                    "enum": .array([.string("test"), .string("live")]),
                ]),
            ]),
            "required": .array([.string("service")]),
        ]),
    ]),
]

func handleRequest(_ request: MCPRequest) -> MCPResponse? {
    switch request.method {
    case "initialize":
        return MCPResponse(
            id: request.id,
            result: .object([
                "protocolVersion": .string("2024-11-05"),
                "capabilities": .object([
                    "tools": .object([:]),
                ]),
                "serverInfo": .object(serverInfo),
            ])
        )

    case "notifications/initialized":
        return nil // notification, no response

    case "tools/list":
        return MCPResponse(
            id: request.id,
            result: .object(["tools": .array(tools)])
        )

    case "tools/call":
        guard let params = request.params,
              let toolName = params["name"]?.stringValue else {
            return MCPResponse(id: request.id, error: MCPError(code: -32602, message: "Missing tool name"))
        }

        switch toolName {
        case "list_keys":
            let keys = listKeys()
            let keysStr = keys.map { dict in
                dict.map { "\($0.key): \($0.value)" }.joined(separator: ", ")
            }.joined(separator: "\n")
            return MCPResponse(
                id: request.id,
                result: .object([
                    "content": .array([
                        .object([
                            "type": .string("text"),
                            "text": .string(keys.isEmpty ? "No keys stored" : keysStr),
                        ])
                    ])
                ])
            )

        case "get_key":
            var service = ""
            var environment: String? = nil

            if case .object(let args) = params["arguments"] {
                service = args["service"]?.stringValue ?? ""
                environment = args["environment"]?.stringValue
            }

            guard !service.isEmpty else {
                return MCPResponse(id: request.id, error: MCPError(code: -32602, message: "Missing 'service' argument"))
            }

            switch getKey(service: service, environment: environment) {
            case .success(let value):
                return MCPResponse(
                    id: request.id,
                    result: .object([
                        "content": .array([
                            .object([
                                "type": .string("text"),
                                "text": .string(value),
                            ])
                        ])
                    ])
                )
            case .failure(let error):
                return MCPResponse(
                    id: request.id,
                    result: .object([
                        "content": .array([
                            .object([
                                "type": .string("text"),
                                "text": .string("Error: \(error)"),
                            ])
                        ]),
                        "isError": .bool(true),
                    ])
                )
            }

        default:
            return MCPResponse(id: request.id, error: MCPError(code: -32601, message: "Unknown tool: \(toolName)"))
        }

    default:
        return MCPResponse(id: request.id, error: MCPError(code: -32601, message: "Unknown method: \(request.method)"))
    }
}

// MARK: - stdio loop

let decoder = JSONDecoder()
let encoder = JSONEncoder()

while let line = readLine() {
    guard let data = line.data(using: .utf8),
          let request = try? decoder.decode(MCPRequest.self, from: data) else {
        continue
    }

    guard let response = handleRequest(request) else {
        continue // notifications don't get responses
    }

    if let responseData = try? encoder.encode(response),
       let responseStr = String(data: responseData, encoding: .utf8) {
        print(responseStr)
        fflush(stdout)
    }
}
