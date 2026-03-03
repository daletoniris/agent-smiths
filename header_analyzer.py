import authres

class HeaderAnalyzer:
    """Analyzes email headers for SPF and DKIM validation."""

    def __init__(self, spf_dkim_score):
        self.spf_dkim_score = spf_dkim_score

    def analyze_headers(self, msg):
        """Analyzes the email headers and returns a score and reasons."""
        score = 0
        reasons = []

        try:
            auth_results_header = msg.get("Authentication-Results")
            if auth_results_header:
                auth_results = authres.AuthenticationResultsHeader.parse(auth_results_header)

                # Check SPF result
                if auth_results.spf and auth_results.spf.result not in ["pass"]:
                    score += self.spf_dkim_score
                    reasons.append(f"Fallo en la validación SPF ({auth_results.spf.result}). El remitente podría no estar autorizado. (+{self.spf_dkim_score} puntos).")

                # Check DKIM result
                if auth_results.dkim and auth_results.dkim[0].result not in ["pass"]:
                    score += self.spf_dkim_score
                    reasons.append(f"Fallo en la validación DKIM ({auth_results.dkim[0].result}). La firma del correo no es válida. (+{self.spf_dkim_score} puntos).")
            else:
                reasons.append("No se encontró la cabecera Authentication-Results.")

        except Exception as e:
            error_message = f"Error analyzing headers: {e}"
            print(error_message)
            reasons.append(error_message)
            return 0, reasons

        return score, reasons