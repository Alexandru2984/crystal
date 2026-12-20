require "uri"

# Passive heuristic signature engine. Matches are investigative leads only;
# they never prove compromise, a successful attack, or enforced blocking.
module ThreatEngine
  record RuleMeta, id : String, tag : String, score : Int32, severity : String, category : String, description : String

  RULES = [
    RuleMeta.new("cmd-injection", "Command Injection", 95, "critical", "RCE", "Shell command execution syntax in URL or query string"),
    RuleMeta.new("shellshock", "Shellshock", 95, "critical", "RCE", "Bash environment function definition injection in request metadata"),
    RuleMeta.new("log4shell", "Log4Shell", 95, "critical", "RCE", "JNDI lookup expression (raw or obfuscated) in URL, User-Agent or Referer"),
    RuleMeta.new("path-traversal", "Path Traversal", 90, "critical", "LFI", "Directory traversal or sensitive OS file read attempt"),
    RuleMeta.new("sqli", "SQLi", 85, "high", "Injection", "SQL injection pattern in URL or query parameter"),
    RuleMeta.new("php-wrapper", "PHP Wrapper", 85, "high", "LFI/RCE", "Dangerous stream wrapper (php://, phar://, expect://, file:///)"),
    RuleMeta.new("ssrf-probe", "SSRF Probe", 85, "high", "SSRF", "Cloud instance metadata or internal admin endpoint target in URL"),
    RuleMeta.new("xss", "XSS", 80, "high", "Client-Side", "Script tag, javascript: URI or inline event handler payload"),
    RuleMeta.new("ssti", "SSTI", 80, "high", "Injection", "Server-side template injection expression or object traversal"),
    RuleMeta.new("scanner-tool", "Scanner Tool", 75, "high", "Recon", "Known automated security scanner signature in User-Agent"),
    RuleMeta.new("velocity-burst", "Velocity Burst", 70, "high", "DoS/Flood", "Abnormal request rate spike (>25 requests in 5 seconds)"),
    RuleMeta.new("sensitive-probe", "Sensitive Probe", 60, "medium", "Recon", "Probing secrets, VCS metadata, configs or admin panels"),
  ]

  SQLI_REGEX              = /(?:union\s+select|'\s*or\s+['"\d\w]+|\b(?:select|insert|update|delete|drop|alter)\b\s+.*\b(?:from|into|table|database)\b|information_schema|sleep\(\s*\d+\s*\)|benchmark\(\s*\d+\s*,|--\s*$|\/\*.*\*\/)/i
  TRAVERSAL_REGEX         = /(?:\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/|\.\.%2f|\/etc\/(?:passwd|shadow|hosts)|(?:win|boot)\.ini|windows\/system32)/i
  SENSITIVE_PROBE_REGEX   = /(?:\/\.env(?:\.[\w.-]+)?|\/\.git\/|\/\.aws\/|\/\.ssh\/|\/\.hg\/|\/\.svn\/|\/\.htaccess|\/\.htpasswd|wp-config\.php|wp-login\.php|xmlrpc\.php|phpmyadmin|id_rsa|\/actuator\/|\/telescope\/|\/solr\/|\/cgi-bin\/|\/server-status|\/server-info|\/_profiler\/|\/\.well-known\/pki-validation|\.bak$|\.sql$|\.swp$)/i
  COMMAND_INJECTION_REGEX = /(?:;\s*(?:cat|ls|id|whoami|curl|wget|bash|sh|nc|python|perl)\b|\|\s*(?:cat|id|whoami|bash|sh)\b|\$\((?:whoami|id|cat)\b|`\s*(?:whoami|id)\s*`)/i
  SHELLSHOCK_REGEX        = /\(\s*\)\s*\{[^}]{0,32}\}\s*;/
  LOG4SHELL_REGEX         = /\$\{\s*jndi\s*:/i
  LOG4SHELL_OBF_REGEX     = /\$\{(?:(?:lower|upper)\s*:([^}{]{1,16})|[^}{]{0,24}:-([^}{]{1,16}))\}/i
  PHP_WRAPPER_REGEX       = /(?:(?:php|phar|expect|zip|glob):\/\/|data:\/\/text\/(?:plain|html)|file:\/\/\/)/i
  SSRF_PROBE_REGEX        = /(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|metadata\.google\.internal|metadata\.goog\b)/i
  XSS_REGEX               = /(?:<\s*script\b|javascript\s*:|<\s*svg\b[^>]{0,80}\bonload\s*=|\bon(?:error|load|focus|mouseover|animationstart)\s*=|document\.cookie)/i
  SSTI_REGEX              = /(?:\{\{\s*\d+\s*[*+\/-]\s*\d+\s*\}\}|<%=\s*[^%]{1,80}%>|#\{\s*\d+\s*[*+\/-]\s*\d+\s*\}|__(?:class|mro|subclasses|globals|builtins)__)/i

  SCANNER_TOKENS = [
    "sqlmap", "nikto", "nmap", "masscan", "nuclei", "ffuf", "gobuster",
    "dirsearch", "wfuzz", "hydra", "acunetix", "nessus", "openvas",
    "feroxbuster", "wpscan", "arachni", "whatweb", "zgrab", "burpsuite",
    "owasp zap",
  ]

  def self.catalog : Array(RuleMeta)
    RULES
  end

  private def self.decode_twice(value : String) : String
    decoded = value
    2.times do
      next_value = URI.decode_www_form(decoded)
      break if next_value == decoded
      decoded = next_value
    rescue
      break
    end
    decoded
  end

  private def self.deobfuscate_jndi(value : String) : String
    result = value
    3.times do
      next_value = result.gsub(LOG4SHELL_OBF_REGEX) { |_, m| m[1]? || m[2]? || "" }
      break if next_value == result
      result = next_value
    end
    result
  end

  def self.evaluate(path : String, user_agent : String, is_burst : Bool, referer : String = "") : ThreatEvaluation
    path_decoded = decode_twice(path)
    path_combined = "#{path} #{path_decoded}"
    ref_decoded = referer.empty? || referer == "-" ? "" : decode_twice(referer)
    ua_decoded = user_agent.includes?('%') ? decode_twice(user_agent) : user_agent
    meta_combined = "#{path_combined} #{ref_decoded} #{user_agent} #{ua_decoded}"

    if COMMAND_INJECTION_REGEX.match(path_combined)
      return ThreatEvaluation.new(true, 95, "Command Injection", "Shell command execution signature")
    end

    if SHELLSHOCK_REGEX.match(meta_combined)
      return ThreatEvaluation.new(true, 95, "Shellshock", "Bash function injection signature in request metadata")
    end

    if LOG4SHELL_REGEX.match(meta_combined) || (meta_combined.includes?("${") && LOG4SHELL_REGEX.match(deobfuscate_jndi(meta_combined)))
      return ThreatEvaluation.new(true, 95, "Log4Shell", "JNDI lookup expression detected in request")
    end

    if TRAVERSAL_REGEX.match(path_combined)
      return ThreatEvaluation.new(true, 90, "Path Traversal", "Directory traversal / LFI file reading attempt")
    end

    if SQLI_REGEX.match(path_combined)
      return ThreatEvaluation.new(true, 85, "SQLi", "SQL Injection pattern in URL or query parameter")
    end

    if PHP_WRAPPER_REGEX.match(path_combined)
      return ThreatEvaluation.new(true, 85, "PHP Wrapper", "Stream wrapper payload in URL or query parameter")
    end

    if SSRF_PROBE_REGEX.match(path_combined)
      return ThreatEvaluation.new(true, 85, "SSRF Probe", "Cloud metadata endpoint referenced in URL")
    end

    if XSS_REGEX.match("#{path_combined} #{ref_decoded}")
      return ThreatEvaluation.new(true, 80, "XSS", "Cross-site scripting pattern in URL or referrer")
    end

    if SSTI_REGEX.match(path_combined)
      return ThreatEvaluation.new(true, 80, "SSTI", "Template injection expression in URL or query parameter")
    end

    if SENSITIVE_PROBE_REGEX.match(path_combined)
      return ThreatEvaluation.new(true, 60, "Sensitive Probe", "Targeting credentials, configs, or administrative panels")
    end

    if is_burst
      return ThreatEvaluation.new(true, 70, "Velocity Burst", "Abnormal request rate spike (>25 requests in 5s)")
    end

    ua_lower = user_agent.downcase
    if SCANNER_TOKENS.any? { |token| ua_lower.includes?(token) }
      return ThreatEvaluation.new(true, 75, "Scanner Tool", "Known offensive security scanner in User-Agent")
    end

    ThreatEvaluation.new(false, 0, nil, nil)
  end
end
