import sys
import json
import math
import argparse
from typing import Dict, Any, Generator, Optional

# ---------------------------------------------------------
# 1. Contextual Profiles & Matrix Configurations
# ---------------------------------------------------------
# In production, this would be loaded from a vector DB (Qdrant) or Postgres.
# These represent the baseline covariance matrices for specific server states.
PROFILES = {
    "db-hardened": {
        "expected_entropy": 3.2,
        "max_read_variance": 1024 * 1024 * 50, # 50MB baseline
        "expected_ports": [443, 1433, 5432]
    },
    "backup_window": {
        "expected_entropy": 4.5,
        "max_read_variance": 1024 * 1024 * 5000, # 5GB baseline
        "expected_ports": [22, 443, 445]
    }
}

# ---------------------------------------------------------
# 2. Engine Components
# ---------------------------------------------------------

class ProxyFirewall:
    """Strips all identity, demographic, and non-operational noise."""
    @staticmethod
    def sanitize(payload: Dict[str, Any]) -> Dict[str, Any]:
        # Extract ONLY raw server telemetry. Drop all other metadata.
        return {
            "process_name": payload.get("process_name", "unknown"),
            "bytes_read": payload.get("bytes_read", 0),
            "outbound_entropy": payload.get("outbound_entropy", 0.0),
            "destination_ip": payload.get("destination_ip", "0.0.0.0"),
            "destination_port": payload.get("destination_port", 0)
        }

class CausalGraphFilter:
    """Evaluates the structural relationship between discrete metrics."""
    @staticmethod
    def detect_tunneling(telemetry: Dict[str, Any]) -> tuple[bool, str]:
        # Causal Link: High DB read -> immediate high entropy outbound over non-standard port
        is_high_entropy = telemetry["outbound_entropy"] > 7.5
        is_high_read = telemetry["bytes_read"] > (1024 * 1024 * 100) # 100MB+
        
        if is_high_read and is_high_entropy:
            return True, "High internal read causally linked to high-entropy outbound flow (Possible DNS/ICMP Tunnel)"
        return False, "Nominal"

class MahalanobisEngine:
    """Calculates statistical distance from the contextual baseline."""
    def __init__(self, profile_name: str):
        self.profile = PROFILES.get(profile_name, PROFILES["db-hardened"])

    def calculate_distance(self, telemetry: Dict[str, Any]) -> float:
        # Simplified representation of matrix calculation for demonstration.
        # In production, this utilizes numpy/scipy: distance.mahalanobis(u, v, VI)
        
        entropy_variance = max(0, telemetry["outbound_entropy"] - self.profile["expected_entropy"])
        read_variance = max(0, telemetry["bytes_read"] - self.profile["max_read_variance"]) / (1024*1024)
        
        # Penalize non-standard ports heavily
        port_penalty = 0 if telemetry["destination_port"] in self.profile["expected_ports"] else 5.0
        
        # Raw mathematical distance calculation
        distance = math.sqrt((entropy_variance ** 2) + (read_variance * 0.1) + port_penalty)
        return round(distance, 3)

# ---------------------------------------------------------
# 3. Core Ingestion & Execution Loop
# ---------------------------------------------------------

def stream_stdin_payloads() -> Generator[dict, None, None]:
    """Yields payloads piped into standard input with zero buffering."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            print(f"[ERROR] Malformed JSON payload dropped: {line[:50]}", file=sys.stderr)

def hunt(profile: str, threshold: float, exclude_cidr: Optional[str], verbose: bool):
    """Main execution loop for the Blunt AI hunter."""
    print(f"[INIT] Blunt AI Engine Active | Profile: {profile} | Threshold: {threshold}", file=sys.stderr)
    
    mahalanobis_engine = MahalanobisEngine(profile)
    
    for raw_payload in stream_stdin_payloads():
        # 1. Sanitize via Proxy Firewall
        clean_telemetry = ProxyFirewall.sanitize(raw_payload)
        
        # Simple Exclusion Filter
        if exclude_cidr and clean_telemetry["destination_ip"].startswith(exclude_cidr.replace('.0/24', '')):
            continue

        # 2. Calculate Distance Vector
        distance = mahalanobis_engine.calculate_distance(clean_telemetry)
        
        # 3. Check Causal Links
        is_tunneling, causal_reason = CausalGraphFilter.detect_tunneling(clean_telemetry)
        
        # 4. Trigger Anomaly Buffer Interrupt
        if distance >= threshold or is_tunneling:
            alert = {
                "timestamp": "CURRENT_EPOCH",
                "status": "ANOMALY_INTERRUPT",
                "hunting_profile": profile,
                "vector_metrics": clean_telemetry
            }
            
            # 5. Append Mathematical Receipts if Requested
            if verbose:
                alert["mathematical_proof"] = {
                    "calculated_mahalanobis_distance": distance,
                    "configured_threshold": threshold,
                    "causal_link": causal_reason if is_tunneling else "Statistical divergence",
                    "voronoi_space_cell_id": hash(clean_telemetry["process_name"]) % 10000 # Simulated SQ8 partition
                }
                
            # Output directly to stdout for piping to other tools
            print(json.dumps(alert))
            sys.stdout.flush()

# ---------------------------------------------------------
# 4. CLI Entry Point
# ---------------------------------------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Blunt AI CLI - Advanced Adversarial Hunting Engine")
    parser.add_argument("--profile", type=str, default="db-hardened", help="Contextual baseline profile (e.g., db-hardened)")
    parser.add_argument("--threshold", type=float, default=3.5, help="Mahalanobis anomaly threshold")
    parser.add_argument("--exclude-cidr", type=str, help="Ignore specific IP ranges (e.g., 10.0.4.0/24)")
    parser.add_argument("--verbose", action="store_true", help="Output raw mathematical telemetry receipts")
    
    args = parser.parse_args()
    
    try:
        hunt(
            profile=args.profile, 
            threshold=args.threshold, 
            exclude_cidr=args.exclude_cidr, 
            verbose=args.verbose
        )
    except KeyboardInterrupt:
        print("\n[TERMINATED] Data hunt aborted by operator.", file=sys.stderr)
        sys.exit(0)