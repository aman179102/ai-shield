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
        (re.compile(r"\b(?:or|and)\s+[\w.]+\s*[=<>!]+\s*[\w.'\"]+\s*(?:--|#|\"|'|;|$)", re.I), 0.85, 0.75, "tautology"),
        (re.compile(r"\b(?:select|insert|update|delete|drop|alter|truncate|create)\s+[\s\S]{1,100}?\b(?:from|into|table|database|where)\b", re.I), 0.80, 0.70, "sql_operation"),
        (re.compile(r"[;']\s*(?:--|#|\/\*)[\s\S]*?(?:\*\/|$)", re.M), 0.75, 0.65, "comment_termination"),
        (re.compile(r"\b(?:select\s+\*\s+from|insert\s+into\s+\w+\s*\()", re.I), 0.78, 0.68, "basic_injection"),
        
        # Lower confidence indicators that gain weight when combined
        (re.compile(r"\b(?:1=1|1=0|'\s*or\s*['\d]|'\s*--|'\s*#)", re.I), 0.65, 0.60, "basic_test"),
        (re.compile(r"\b(?:concat\s*\(|char\s*\(|ascii\s*\()", re.I), 0.70, 0.65, "string_ops"),
        (re.compile(r"\b(?:if\s*\(|case\s+when\s+.*\s+then)", re.I), 0.68, 0.62, "conditional_logic"),
    ]

    def _calculate_context_boost(self, match1: dict, match2: dict, max_distance: int = 200) -> float:
        """Calculate boost based on proximity between two matches."""
        # Calculate distance between matches
        distance = abs(match1['start'] - match2['end'])
        
        # No boost if matches are too far apart
        if distance > max_distance:
            return 0.0
            
        # Calculate boost based on proximity (closer = higher boost)
        proximity_ratio = 1.0 - (distance / max_distance)
        return min(0.3, 0.1 + (proximity_ratio * 0.2))  # Boost between 0.1 and 0.3

    def _find_contextual_groups(self, matches: List[dict], max_gap: int = 200) -> List[List[dict]]:
        """Group matches that are close to each other in the text."""
        if not matches:
            return []
            
        # Sort matches by their start position
        sorted_matches = sorted(matches, key=lambda x: x['start'])
        
        groups = []
        current_group = [sorted_matches[0]]
        
        for i in range(1, len(sorted_matches)):
            prev_match = sorted_matches[i-1]
            curr_match = sorted_matches[i]
            
            # If current match is close to the previous one, add to current group
            if (curr_match['start'] - prev_match['end']) <= max_gap:
                current_group.append(curr_match)
            else:
                # Start a new group
                if len(current_group) > 0:
                    groups.append(current_group)
                current_group = [curr_match]
        
        # Add the last group
        if current_group:
            groups.append(current_group)
            
        return groups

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
                        'snippet': text[max(0, m.start() - 30):min(len(text), m.end() + 30)],
                        'context_boosts': []  # Track boosts from other matches
                    }
                    category_matches[category].append(match_info)
                    all_matches.append(match_info)
            
            if not all_matches:
                return
            
            # Sort all matches by position for better evidence presentation
            all_matches.sort(key=lambda x: x['start'])
            
            # Find groups of matches that are close to each other
            context_groups = self._find_contextual_groups(all_matches)
            
            # Calculate contextual boosts between matches within each group
            for group in context_groups:
                for i in range(len(group)):
                    for j in range(i + 1, len(group)):
                        boost = self._calculate_context_boost(group[i], group[j])
                        if boost > 0:
                            group[i]['context_boosts'].append({
                                'from_category': group[j]['category'],
                                'boost': boost
                            })
                            group[j]['context_boosts'].append({
                                'from_category': group[i]['category'],
                                'boost': boost
                            })
            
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
                
                # Base boost for multiple matches of same pattern
                match_boost = min(0.15, 0.05 * (match_count - 1))
                
                # Calculate contextual boost from other categories
                context_boost = 0.0
                context_sources = set()
                
                for m in category_matches_list:
                    for boost_info in m['context_boosts']:
                        if boost_info['from_category'] != category:  # Only cross-category boosts
                            context_boost += boost_info['boost']
                            context_sources.add(boost_info['from_category'])
                
                # Cap the total context boost
                context_boost = min(0.3, context_boost)
                
                # Calculate final score and confidence with boosts
                score = min(1.0, base_score + match_boost + (context_boost * 0.7))
                confidence = min(1.0, base_conf + (match_boost * 0.5) + (context_boost * 0.5))
                
                # Add evidence of all matches for this category
                evidence_matches = [{
                    'match': m['match'],
                    'position': m['start'],
                    'snippet': m['snippet'],
                    'context_boosts': [
                        f"{b['from_category']} (+{b['boost']:.2f})" 
                        for b in m['context_boosts']
                    ]
                } for m in category_matches_list[:5]]  # Limit to first 5 matches
                
                # Add context information to the message if applicable
                context_msg = ""
                if context_sources:
                    context_msg = f" (boosted by context from: {', '.join(sorted(context_sources))})"
                
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        threat_type=ThreatType.SQL_INJECTION,
                        confidence=confidence,
                        score=score,
                        message=f"SQL injection pattern detected: {category} ({match_count} {'matches' if match_count > 1 else 'match'}{context_msg})",
                        location=location,
                        evidence={
                            'category': category,
                            'match_count': match_count,
                            'context_sources': list(context_sources),
                            'context_boost': round(context_boost, 2),
                            'matches': evidence_matches,
                            'pattern': self._get_pattern_for_category(category)
                        },
                    )
                )
            
            # Add correlation finding for context groups with multiple categories
            for group in context_groups:
                group_categories = set(m['category'] for m in group)
                if len(group_categories) >= 2:
                    # Calculate group score based on proximity and diversity
                    proximity_score = min(0.3, 0.1 + (0.05 * len(group)))
                    diversity_score = min(0.4, 0.1 * len(group_categories))
                    correlation_score = min(1.0, 0.6 + proximity_score + diversity_score)
                    
                    # Calculate confidence based on individual confidences
                    avg_confidence = sum(m['confidence'] for m in group) / len(group)
                    correlation_confidence = min(1.0, 0.7 + (avg_confidence * 0.3))
                    
                    # Get context window
                    start_pos = min(m['start'] for m in group)
                    end_pos = max(m['end'] for m in group)
                    context_window = text[max(0, start_pos - 50):min(len(text), end_pos + 50)]
                    
                    findings.append(
                        Finding(
                            detector_id=self.detector_id,
                            threat_type=ThreatType.SQL_INJECTION,
                            confidence=correlation_confidence,
                            score=correlation_score,
                            message=f"Correlated SQL injection indicators in close proximity ({len(group_categories)} techniques)",
                            location=location,
                            evidence={
                                'categories': sorted(group_categories),
                                'match_count': len(group),
                                'context_window': context_window,
                                'techniques': [{
                                    'category': cat,
                                    'count': sum(1 for m in group if m['category'] == cat),
                                    'example': next(m['match'] for m in group if m['category'] == cat)[:100] + '...'
                                } for cat in group_categories]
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
