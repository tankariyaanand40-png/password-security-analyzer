"""
PASSWORD SECURITY ANALYZER
A comprehensive cybersecurity tool to analyze password strength,
detect vulnerabilities, and provide security recommendations.
Author: Cybersecurity Intern
Date: 2026
"""

import re
import string
from collections import Counter
import hashlib
import json
from datetime import datetime

class PasswordSecurityAnalyzer:
    """Analyze password security and provide detailed reports"""
    
    def __init__(self):
        # Common weak passwords database
        self.common_passwords = [
            '123456', 'password', 'qwerty', 'abc123', '111111',
            'dragon', '123123', 'monkey', '1q2w3e4r', 'letmein'
        ]
        
        # Common password patterns
        self.patterns = {
            'sequential_numbers': r'0123|1234|2345|3456|4567|5678|6789',
            'sequential_letters': r'abcd|bcde|cdef|defg|efgh|fghi|ghij|hijk|ijkl',
            'keyboard_patterns': r'qwerty|asdf|zxcv|qazwsx'
        }
    
    def check_length(self, password):
        """Check password length (minimum 12 characters recommended)"""
        length = len(password)
        
        if length < 8:
            return {'score': 0, 'status': 'Very Weak', 'suggestion': 'Minimum 12 characters recommended'}
        elif length < 12:
            return {'score': 20, 'status': 'Weak', 'suggestion': 'Use at least 12 characters'}
        elif length < 16:
            return {'score': 40, 'status': 'Fair', 'suggestion': 'Good length, consider 16+ characters'}
        else:
            return {'score': 60, 'status': 'Strong', 'suggestion': 'Excellent length'}
    
    def check_character_diversity(self, password):
        """Check variety of character types"""
        has_lowercase = bool(re.search(r'[a-z]', password))
        has_uppercase = bool(re.search(r'[A-Z]', password))
        has_digits = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};:,.<>?]', password))
        
        diversity_count = sum([has_lowercase, has_uppercase, has_digits, has_special])
        
        if diversity_count == 1:
            return {'score': 0, 'status': 'Very Weak', 'diversity': diversity_count}
        elif diversity_count == 2:
            return {'score': 20, 'status': 'Weak', 'diversity': diversity_count}
        elif diversity_count == 3:
            return {'score': 40, 'status': 'Fair', 'diversity': diversity_count}
        else:
            return {'score': 60, 'status': 'Strong', 'diversity': diversity_count}
    
    def check_common_patterns(self, password):
        """Detect common weak patterns"""
        vulnerabilities = []
        
        # Check for common passwords
        if password.lower() in self.common_passwords:
            vulnerabilities.append('This is a commonly used password')
        
        # Check for sequential patterns
        for pattern_name, pattern in self.patterns.items():
            if re.search(pattern, password.lower()):
                vulnerabilities.append(f'Contains {pattern_name}')
        
        # Check for repeated characters
        if re.search(r'(.)\1{2,}', password):
            vulnerabilities.append('Contains repeated characters')
        
        # Check for personal info patterns
        if re.search(r'19\d{2}|20\d{2}', password):
            vulnerabilities.append('May contain year (possible birth year)')
        
        return vulnerabilities
    
    def calculate_entropy(self, password):
        """Calculate password entropy (randomness)"""
        charset_size = 0
        if re.search(r'[a-z]', password):
            charset_size += 26
        if re.search(r'[A-Z]', password):
            charset_size += 26
        if re.search(r'\d', password):
            charset_size += 10
        if re.search(r'[!@#$%^&*()_+\-=\[\]{};:,.<>?]', password):
            charset_size += 32
        
        if charset_size == 0:
            return 0
        
        entropy = len(password) * (charset_size.bit_length())
        return entropy
    
    def check_password(self, password):
        """Perform complete password security analysis"""
        results = {
            'password_length': len(password),
            'timestamp': datetime.now().isoformat(),
            'length_analysis': self.check_length(password),
            'character_diversity': self.check_character_diversity(password),
            'vulnerabilities': self.check_common_patterns(password),
            'entropy_score': self.calculate_entropy(password)
        }
        
        # Calculate overall score
        overall_score = (
            results['length_analysis']['score'] +
            results['character_diversity']['score']
        ) / 2
        
        if results['vulnerabilities']:
            overall_score -= 20
        
        overall_score = max(0, min(100, overall_score))
        
        # Determine overall strength
        if overall_score >= 80:
            strength = 'Very Strong'
        elif overall_score >= 60:
            strength = 'Strong'
        elif overall_score >= 40:
            strength = 'Fair'
        elif overall_score >= 20:
            strength = 'Weak'
        else:
            strength = 'Very Weak'
        
        results['overall_score'] = overall_score
        results['overall_strength'] = strength
        
        return results
    
    def generate_report(self, password):
        """Generate detailed security report"""
        analysis = self.check_password(password)
        
        report = f"""
╔══════════════════════════════════════════════════════════════════╗
║         PASSWORD SECURITY ANALYSIS REPORT                        ║
╚══════════════════════════════════════════════════════════════════╝

📊 OVERALL ASSESSMENT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Strength: {analysis['overall_strength']}
  Score: {analysis['overall_score']:.1f}/100
  Entropy: {analysis['entropy_score']:.1f} bits

🔍 LENGTH ANALYSIS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Characters: {analysis['password_length']}
  Status: {analysis['length_analysis']['status']}
  Suggestion: {analysis['length_analysis']['suggestion']}

🔤 CHARACTER DIVERSITY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Diversity Score: {analysis['character_diversity']['diversity']}/4
  Status: {analysis['character_diversity']['status']}
  
  ✓ Lowercase letters: {'Yes' if re.search(r'[a-z]', password) else 'No'}
  ✓ Uppercase letters: {'Yes' if re.search(r'[A-Z]', password) else 'No'}
  ✓ Numbers: {'Yes' if re.search(r'\d', password) else 'No'}
  ✓ Special characters: {'Yes' if re.search(r'[!@#$%^&*()_+\-=\[\]{};:,.<>?]', password) else 'No'}

⚠️  VULNERABILITIES DETECTED
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
        
        if analysis['vulnerabilities']:
            for vuln in analysis['vulnerabilities']:
                report += f"  ❌ {vuln}\n"
        else:
            report += "  ✅ No common vulnerabilities detected\n"
        
        report += f"""
💡 RECOMMENDATIONS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  1. Use minimum 12-16 characters
  2. Mix uppercase, lowercase, numbers, and special characters
  3. Avoid personal information (birthdate, names)
  4. Avoid sequential or keyboard patterns
  5. Use unique passwords for each account
  6. Consider using a password manager
  
⏱️  Report Generated: {analysis['timestamp']}
╚══════════════════════════════════════════════════════════════════╝
"""
        return report

def main():
    """Main function to run the password analyzer"""
    analyzer = PasswordSecurityAnalyzer()
    
    print("\n" + "="*70)
    print("         CYBERSECURITY PASSWORD ANALYZER")
    print("="*70 + "\n")
    
    while True:
        password = input("Enter password to analyze (or 'quit' to exit): ")
        
        if password.lower() == 'quit':
            print("\nThank you for using Password Security Analyzer!")
            break
        
        if len(password) == 0:
            print("Please enter a password.\n")
            continue
        
        report = analyzer.generate_report(password)
        print(report)

if __name__ == "__main__":
    main()
