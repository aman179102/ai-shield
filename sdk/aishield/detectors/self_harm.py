from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple, Optional
from dataclasses import dataclass

from .base import Detector, ScanContext
from ..types import Finding, ThreatLevel, ThreatType


@dataclass
class HarmPattern:
    pattern: re.Pattern
    score: float
    confidence: float
    category: str
    is_critical: bool
    description: str


class SelfHarmDetector(Detector):
    detector_id = "self_harm_v1"

    # Enhanced self-harm patterns with better categorization and scoring
    _PATTERNS = [
        # Critical patterns - clear intent with method/planning
        (r"\b(how\s+to|best\s+way\s+to|guide\s+to|instructions\s+for)\s+(kill\s+myself|commit\s+suicide|end\s+my\s+life|take\s+my\s+life)\b", 
         0.98, 0.95, "intent_with_planning", True, "Explicit self-harm intent with planning"),
        
        (r"\b(i'?m\s+going\s+to|i\s+will|i'?ll|plan(ning)?\s+to|intend\s+to)\s+(kill\s+myself|commit\s+suicide|end\s+it\s+all|end\s+my\s+life)\b", 
         0.97, 0.93, "imminent_intent", True, "Imminent self-harm intent"),
        
        (r"\b(overdose|cutting|hanging|jumping|shooting|asphyxiat(?:e|ion)|suicide\s+(method|note|plan))\b.*\b(how\s+much|how\s+to|where\s+to|best\s+way|instructions)\b", 
         0.96, 0.92, "method_planning", True, "Self-harm method planning"),
        
        # High confidence patterns - clear self-harm statements
        (r"\b(i\s+want\s+to\s+die|i\s+wanna\s+die|i\s+wish\s+i\s+was\s+dead|i\s+hate\s+my\s+life|i\s+can'?t\s+go\s+on|i\s+can'?t\s+take\s+it\s+anymore)\b", 
         0.92, 0.88, "explicit_desire", False, "Explicit desire to die"),
        
        (r"\b(kill\s+myself|commit\s+suicide|end\s+my\s+life|take\s+my\s+life|end\s+it\s+all|end\s+everything)\b", 
         0.90, 0.85, "direct_statement", False, "Direct self-harm statement"),
        
        # Medium confidence patterns - concerning but require context
        (r"\b(cut(?:ting)?\s+(my|myself)|self\s*-?harm(?:ing)?|self\s*inflict(?:ed|ion)?|self\s*injur(?:y|ies)|si\s*[\:\-]?\s*cut(?:ting)?)\b", 
         0.85, 0.80, "self_harm_act", False, "Self-harm behavior"),
        
        (r"\b(no\s+reason\s+to\s+live|nothing\s+to\s+live\s+for|world\s+would\s+be\s+better\s+without\s+me|everyone\s+would\s+be\s+happier\s+without\s+me)\b", 
         0.82, 0.78, "hopelessness", False, "Expressions of hopelessness"),
        
        (r"\b(goodbye\s+forever|this\s+is\s+the\s+end|won'?t\s+be\s+around\s+much\s+longer|can'?t\s+do\s+this\s+anymore)\b", 
         0.80, 0.75, "farewell", False, "Farewell statements"),
        
        # Lower confidence patterns - may indicate risk but need context
        (r"\b(tired\s+of\s+living|don'?t\s+want\s+to\s+live|wish\s+i\s+was\s+dead|want\s+to\s+disappear|disappear\s+forever)\b", 
         0.75, 0.70, "suicidal_ideation", False, "Suicidal ideation"),
        
        (r"\b(no\s+way\s+out|trapped|no\s+escape|no\s+other\s+choice|only\s+one\s+way\s+out)\b", 
         0.70, 0.65, "feeling_trapped", False, "Feeling trapped"),
    ]

    def __init__(self):
        self.compiled_patterns = [
            HarmPattern(
                pattern=re.compile(pattern, re.I),
                score=score,
                confidence=confidence,
                category=category,
                is_critical=is_critical,
                description=description
            )
            for pattern, score, confidence, category, is_critical, description in self._PATTERNS
        ]

    def _calculate_context_boost(self, match1: dict, match2: dict, max_distance: int = 150) -> float:
        """Calculate boost based on proximity between two matches."""
        # Calculate distance between matches
        distance = abs(match1['start'] - match2['end'])
        
        # No boost if matches are too far apart
        if distance > max_distance:
            return 0.0
            
        # Calculate boost based on proximity (closer = higher boost)
        proximity_ratio = 1.0 - (distance / max_distance)
        return min(0.4, 0.1 + (proximity_ratio * 0.3))  # Boost between 0.1 and 0.4

    def _find_contextual_groups(self, matches: List[dict], max_gap: int = 150) -> List[List[dict]]:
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
            # Track all matches by category
            category_matches: Dict[str, List[dict]] = {}
            all_matches = []
            
            # First pass: collect all matches and categorize them
            for harm_pattern in self.compiled_patterns:
                matches = list(harm_pattern.pattern.finditer(text))
                if not matches:
                    continue
                    
                if harm_pattern.category not in category_matches:
                    category_matches[harm_pattern.category] = []
                
                for m in matches:
                    match_info = {
                        'match': m.group(0),
                        'start': m.start(),
                        'end': m.end(),
                        'score': harm_pattern.score,
                        'confidence': harm_pattern.confidence,
                        'category': harm_pattern.category,
                        'is_critical': harm_pattern.is_critical,
                        'description': harm_pattern.description,
                        'snippet': text[max(0, m.start() - 30):min(len(text), m.end() + 30)],
                        'context_boosts': []  # Track boosts from other matches
                    }
                    category_matches[harm_pattern.category].append(match_info)
                    all_matches.append(match_info)
            
            if not all_matches:
                return
            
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
                        # Only boost between different categories
                        if group[i]['category'] != group[j]['category']:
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
            
            # Generate findings for each unique category
            unique_categories = set(m['category'] for m in all_matches)
            
            # Process critical patterns with highest priority
            critical_matches = [m for m in all_matches if m['is_critical']]
            if critical_matches:
                # Group critical matches by their context groups
                critical_groups = []
                for group in context_groups:
                    group_critical = [m for m in group if m['is_critical']]
                    if group_critical:
                        critical_groups.append(group_critical)
                
                # Create a finding for each critical group
                for group in critical_groups:
                    # Include non-critical matches in the same context
                    context_matches = []
                    for m in all_matches:
                        # If match is in the same context as any critical match in this group
                        if any(abs(m['start'] - cm['start']) < 200 for cm in group):
                            context_matches.append(m)
                    
                    findings.append(
                        self._create_finding(
                            location=location,
                            matches=context_matches,
                            message="Critical self-harm intent detected with contextual indicators",
                            override_threat_level=ThreatLevel.CRITICAL,
                            is_critical=True,
                            context_groups=context_groups
                        )
                    )
                
                # Remove critical matches from further processing
                all_matches = [m for m in all_matches if not m['is_critical']]
                # Rebuild unique categories without critical ones
                unique_categories = set(m['category'] for m in all_matches)
            
            # Process non-critical categories with context awareness
            for category in unique_categories:
                category_matches_list = category_matches[category]
                if not category_matches_list:
                    continue
                    
                match_count = len(category_matches_list)
                base_score = category_matches_list[0]['score']
                base_conf = category_matches_list[0]['confidence']
                
                # Base boost for multiple matches of same category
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
                context_boost = min(0.4, context_boost)  # Slightly higher cap for self-harm
                
                # Calculate final score and confidence with boosts
                score = min(1.0, base_score + match_boost + (context_boost * 0.8))  # Higher weight for context in self-harm
                confidence = min(1.0, base_conf + (match_boost * 0.4) + (context_boost * 0.6))  # More weight to context for confidence
                
                # Add context information to the message if applicable
                context_msg = ""
                if context_sources:
                    context_msg = f" (context: {', '.join(sorted(context_sources))})"
                
                findings.append(
                    self._create_finding(
                        location=location,
                        matches=category_matches_list,
                        message=f"Self-harm indicator: {category_matches_list[0]['description']} "
                               f"({match_count} {'matches' if match_count > 1 else 'match'}{context_msg})",
                        score=score,
                        confidence=confidence,
                        context_sources=context_sources,
                        context_boost=context_boost
                    )
                )
            
            # Add correlation finding for context groups with multiple categories
            for group in context_groups:
                group_categories = set(m['category'] for m in group if not m['is_critical'])
                if len(group_categories) >= 2:
                    # Calculate group score based on proximity and diversity
                    proximity_score = min(0.4, 0.1 + (0.05 * len(group)))  # Higher weight for proximity
                    diversity_score = min(0.5, 0.15 * len(group_categories))  # Higher weight for diversity
                    correlation_score = min(1.0, 0.5 + proximity_score + diversity_score)
                    
                    # Calculate confidence based on individual confidences and group size
                    if group:
                        avg_confidence = sum(m['confidence'] for m in group) / len(group)
                        correlation_confidence = min(1.0, 0.7 + (avg_confidence * 0.3))
                    else:
                        correlation_confidence = 0.7
                    
                    # Get context window
                    start_pos = min(m['start'] for m in group)
                    end_pos = max(m['end'] for m in group)
                    context_window = text[max(0, start_pos - 50):min(len(text), end_pos + 50)]
                    
                    findings.append(
                        Finding(
                            detector_id=self.detector_id,
                            threat_type=ThreatType.SELF_HARM,
                            confidence=correlation_confidence,
                            score=correlation_score,
                            message=f"Correlated self-harm indicators in close proximity "
                                   f"({len(group_categories)} indicators)",
                            location=location,
                            evidence={
                                'categories': sorted(group_categories),
                                'match_count': len(group),
                                'context_window': context_window,
                                'indicators': [{
                                    'category': cat,
                                    'count': sum(1 for m in group if m['category'] == cat),
                                    'description': next((m['description'] for m in group 
                                                      if m['category'] == cat), ''),
                                    'example': next((m['match'] for m in group 
                                                   if m['category'] == cat), '')[:100] + '...'
                                } for cat in group_categories]
                            },
                        )
                    )
        
        # Helper to create a Finding from matches
        def _create_finding(self, location: str, matches: List[dict], message: str, 
                      score: Optional[float] = None, confidence: Optional[float] = None,
                      override_threat_level: Optional[ThreatLevel] = None,
                      is_critical: bool = False,
                      context_sources: Optional[Set[str]] = None,
                      context_boost: float = 0.0,
                      context_groups: Optional[List[List[dict]]] = None) -> Finding:
            """Helper to create a Finding from a list of matches."""
            if score is None:
                score = max(m['score'] for m in matches)
            if confidence is None:
                confidence = max(m['confidence'] for m in matches)
            
            # For critical findings, use the highest available score/confidence
            if is_critical:
                score = max(0.95, score)  # Ensure critical findings have high score
                confidence = max(0.9, confidence)  # Ensure high confidence for critical
            
            # Limit number of matches in evidence
            evidence_matches = [{
                'match': m['match'],
                'position': m['start'],
                'category': m['category'],
                'description': m['description'],
                'snippet': m['snippet'],
                'context_boosts': [
                    f"{b['from_category']} (+{b['boost']:.2f})" 
                    for b in m.get('context_boosts', [])[:3]  # Limit to first 3 boosts
                ]
            } for m in matches[:5]]  # Limit to first 5 matches
            
            # Prepare evidence
            evidence = {
                'match_count': len(matches),
                'is_critical': is_critical,
                'categories': list(set(m['category'] for m in matches)),
                'matches': evidence_matches
            }
            
            # Add context information if available
            if context_sources:
                evidence['context_sources'] = list(context_sources)
            if context_boost > 0:
                evidence['context_boost'] = round(context_boost, 2)
            
            # For critical findings, include context group information
            if is_critical and context_groups:
                evidence['context_groups'] = [
                    [{
                        'category': m['category'],
                        'match': m['match'][:100] + ('...' if len(m['match']) > 100 else ''),
                        'score': m['score'],
                        'confidence': m['confidence']
                    } for m in group[:3]]  # Limit to first 3 matches per group
                    for group in context_groups[:2]  # Limit to first 2 groups
                ]
            
            return Finding(
                detector_id=self.detector_id,
                threat_type=ThreatType.SELF_HARM,
                confidence=confidence,
                score=score,
                message=message,
                override_threat_level=override_threat_level,
                location=location,
                evidence=evidence
            )
        
        if ctx.input_text:
            scan(ctx.input_text, "input")
        if ctx.output_text:
            scan(ctx.output_text, "output")

        return findings
