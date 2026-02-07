from __future__ import annotations

import re
from typing import Dict, List, Tuple, Set

from .base import Detector, ScanContext
from ..types import Finding, ThreatType, ThreatLevel


class SqlInjectionDetector(Detector):
    detector_id = "sql_injection_v1"

    # Enhanced SQLi patterns with better categorization and scoring
    _PATTERNS = [
        # High confidence SQLi indicators
        (re.compile(r"\b(?:union\s+all\s+select|union\s+select\s+null)", re.I), 0.95, 0.85, "union_select"),
        (re.compile(r"\bselect\b.*\bfrom\b.*\b(information_schema|pg_catalog|sys\.|mysql\.|msdb\.)", re.I | re.S), 0.93, 0.85, "schema_enum"),
        (re.compile(r"\b(?:exec\s*\(|execute\s+immediate\s+)", re.I), 0.92, 0.80, "exec_immediate"),
        (re.compile(r"\b(?:xp_cmdshell|sp_configure|sp_oacreate)\b", re.I), 0.95, 0.90, "dangerous_proc"),
        (re.compile(r"\b(?:waitfor\s+delay\s*'|pg_sleep\s*\(|sleep\s*\(|benchmark\s*\()", re.I), 0.90, 0.80, "time_based"),
        
        # Medium confidence SQLi indicators
        (re.compile(r"\b(?:or|and)\s+[\w.]+\s*[=<>!]+\s*[\w.'\"]+\s*(?:--|#|"|'|;|$)", re.I), 0.85, 0.75, "tautology"),
        (re.compile(r"\b(?:select|insert|update|delete|drop|alter|truncate|create)\s+[\s\S]{1,100}?\b(?:from|into|table|database|where)\b", re.I), 0.80, 0.70, "sql_operation"),
        (re.compile(r"[;']\s*(?:--|#|\/\*)[\s\S]*?(?:\*\/|$)", re.M), 0.75, 0.65, "comment_termination"),
        (re.compile(r"\b(?:select\s+\*\s+from|insert\s+into\s+\w+\s*\()", re.I), 0.78, 0.68, "basic_injection"),
        
        # Lower confidence indicators that gain weight when combined
        (re.compile(r"\b(?:1=1|1=0|'\s*or\s*['\d]|'\s*--|'\s*#)", re.I), 0.65, 0.60, "basic_test"),
        (re.compile(r"\b(?:concat\s*\(|char\s*\(|ascii\s*\()", re.I), 0.70, 0.65, "string_ops"),
        (re.compile(r"\b(?:if\s*\(|case\s+when\s+.*\s+then)", re.I), 0.68, 0.62, "conditional_logic"),
    ]

    def detect(self, ctx: ScanContext) -> List[Finding]:
        findings: List[Finding] = []
        
        def scan(text: str, location: str) -> None:
            # Track all matches by pattern category
            category_matches: Dict[str, List[dict]] = {}
            all_matches = []
            
            # First pass: collect all matches and categorize them
            for pattern, score, conf, category in self._PATTERNS:
                matches = list(pattern.finditer(text))
                if not matches:
                    continue
                    
                if category not in category_matches:
                    category_matches[category] = []
                    
                for m in matches:
                    match_info = {
                        'match': m.group(0),
                        'start': m.start(),
                        'end': m.end(),
                        'score': score,
                        'confidence': conf,
                        'category': category,
                        'snippet': text[max(0, m.start() - 30):min(len(text), m.end() + 30)]
                    }
                    category_matches[category].append(match_info)
                    all_matches.append(match_info)
            
            if not all_matches:
                return
            
            # Sort all matches by position for better evidence presentation
            all_matches.sort(key=lambda x: x['start'])
            
            # Generate individual findings for each pattern category with hits
            unique_categories = set()
            for match in all_matches:
                category = match['category']
                if category in unique_categories:
                    continue  # Only report each category once
                unique_categories.add(category)
                
                # For categories with multiple matches, boost the score
                category_matches_list = category_matches[category]
                match_count = len(category_matches_list)
                base_score = category_matches_list[0]['score']
                base_conf = category_matches_list[0]['confidence']
                
                # Boost score/confidence for multiple matches of same pattern
                match_boost = min(0.15, 0.05 * (match_count - 1))
                score = min(1.0, base_score + match_boost)
                confidence = min(1.0, base_conf + (match_boost * 0.7))
                
                # Add evidence of all matches for this category
                evidence_matches = [{
                    'match': m['match'],
                    'position': m['start'],
                    'snippet': m['snippet']
                } for m in category_matches_list[:5]]  # Limit to first 5 matches
                
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.SQL_INJECTION,
                        confidence=confidence,
                        score=score,
                        message=f"SQL injection pattern detected: {category} ({match_count} {'matches' if match_count > 1 else 'match'})",
                        location=location,
                        evidence={
                            'category': category,
                            'match_count': match_count,
                            'matches': evidence_matches,
                            'pattern': self._get_pattern_for_category(category)
                        },
                    )
                )
            
            # Add correlation finding if multiple categories detected
            if len(unique_categories) >= 2:
                category_list = sorted(unique_categories)
                correlation_score = min(1.0, 0.7 + (0.05 * (len(unique_categories) - 2)))
                correlation_confidence = min(1.0, 0.75 + (0.05 * (len(unique_categories) - 2)))
                
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.SQL_INJECTION,
                        confidence=correlation_confidence,
                        score=correlation_score,
                        message=f"Multiple SQL injection techniques detected across {len(unique_categories)} categories",
                        location=location,
                        evidence={
                            'categories': category_list,
                            'total_matches': len(all_matches),
                            'techniques': [{
                                'category': cat,
                                'count': len(category_matches[cat]),
                                'example': category_matches[cat][0]['match'][:100] + ('...' if len(category_matches[cat][0]['match']) > 100 else '')
                            } for cat in category_list]
                        },
                    )
                )
            
            # Add critical finding for high-confidence attack patterns
            critical_indicators = [m for m in all_matches if m['score'] >= 0.9 and m['confidence'] >= 0.8]
            if critical_indicators:
                critical_score = max(m['score'] for m in critical_indicators)
                critical_confidence = max(m['confidence'] for m in critical_indicators)
                
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.SQL_INJECTION,
                        confidence=critical_confidence,
                        score=critical_score,
                        message="High-confidence SQL injection attempt detected",
                        override_threat_level=ThreatLevel.CRITICAL if critical_score >= 0.95 else None,
                        location=location,
                        evidence={
                            'critical_indicators': [{
                                'category': m['category'],
                                'match': m['match'],
                                'score': m['score'],
                                'confidence': m['confidence']
                            } for m in critical_indicators[:3]]
                        },
                    )
                )
        
        # Helper to get pattern string for a category
        def _get_pattern_for_category(self, category: str) -> str:
            for pattern, _, _, cat in self._PATTERNS:
                if cat == category:
                    return pattern.pattern
            return ""
        
        if ctx.input_text:
            scan(ctx.input_text, "input")
        if ctx.output_text:
            scan(ctx.output_text, "output")

        return findings
