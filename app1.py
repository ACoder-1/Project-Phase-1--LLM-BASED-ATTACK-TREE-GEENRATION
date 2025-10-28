"""
Cybersecurity Attack Tree Generator
Professional Corporate Interface

This is the enhanced entry point for our attack tree generation system
with professional UI/UX designed for enterprise presentations.
"""

import streamlit as st
import sys
import os
import plotly.express as px
import pandas as pd
from datetime import datetime
from typing import Optional

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.llm_integration import LLMIntegrator
from src.attack_tree import AttackTree
from src.visualization import TreeVisualizer
from src.capec_manager import CapecManager
from src.cve_manager import CVEManager

# Custom CSS for professional styling
def load_custom_css():
    st.markdown("""
    <style>
    /* Main container styling */
    .main-header {
        background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%);
        padding: 2rem 1rem;
        border-radius: 10px;
        margin-bottom: 2rem;
        color: white;
        text-align: center;
    }
    
    .main-header h1 {
        font-size: 2.5rem;
        font-weight: 700;
        margin-bottom: 0.5rem;
        color: white !important;
    }
    
    .main-header p {
        font-size: 1.1rem;
        opacity: 0.9;
        max-width: 800px;
        margin: 0 auto;
    }
    
    /* Configuration panel styling */
    .config-panel {
        background: #f8f9fa;
        padding: 1.5rem;
        border-radius: 10px;
        border-left: 4px solid #2a5298;
        margin-bottom: 2rem;
    }
    
    .config-panel h3 {
        color: #2a5298;
        margin-bottom: 1rem;
        font-weight: 600;
    }
    
    /* Metrics styling */
    .metric-container {
        background: white;
        padding: 1.5rem;
        border-radius: 10px;
        box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        border-left: 4px solid #28a745;
        text-align: center;
    }
    
    .metric-value {
        font-size: 2.5rem;
        font-weight: bold;
        color: #2a5298;
    }
    
    .metric-label {
        color: #6c757d;
        font-size: 0.9rem;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    
    /* Status indicators */
    .status-success {
        background: #d4edda;
        color: #155724;
        padding: 0.75rem 1rem;
        border-radius: 8px;
        border-left: 4px solid #28a745;
        margin: 1rem 0;
    }
    
    .status-warning {
        background: #fff3cd;
        color: #856404;
        padding: 0.75rem 1rem;
        border-radius: 8px;
        border-left: 4px solid #ffc107;
        margin: 1rem 0;
    }
    
    .status-info {
        background: #d1ecf1;
        color: #0c5460;
        padding: 0.75rem 1rem;
        border-radius: 8px;
        border-left: 4px solid #17a2b8;
        margin: 1rem 0;
    }
    
    /* Attack vector cards */
    .attack-vector-card {
        background: white;
        padding: 1.5rem;
        border-radius: 10px;
        box-shadow: 0 2px 8px rgba(0,0,0,0.1);
        margin: 1rem 0;
        border-left: 4px solid #dc3545;
    }
    
    .attack-vector-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 1rem;
    }
    
    .risk-badge {
        padding: 0.25rem 0.75rem;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: bold;
    }
    
    .risk-critical { background: #dc3545; color: white; }
    .risk-high { background: #fd7e14; color: white; }
    .risk-medium { background: #ffc107; color: #000; }
    .risk-low { background: #28a745; color: white; }
    
    /* Footer */
    .footer {
        background: #f8f9fa;
        padding: 2rem 1rem;
        margin-top: 3rem;
        border-radius: 10px;
        text-align: center;
        color: #6c757d;
    }
    
    /* Loading animation */
    .loading-container {
        display: flex;
        justify-content: center;
        align-items: center;
        padding: 2rem;
    }
    
    /* Sidebar styling */
    .css-1d391kg {
        background-color: #f8f9fa;
    }
    
    /* Button styling */
    .stButton > button {
        background: linear-gradient(135deg, #2a5298 0%, #1e3c72 100%);
        border: none;
        border-radius: 8px;
        padding: 0.75rem 2rem;
        font-weight: 600;
        transition: all 0.3s ease;
    }
    
    .stButton > button:hover {
        transform: translateY(-2px);
        box-shadow: 0 4px 8px rgba(42, 82, 152, 0.3);
    }
    </style>
    """, unsafe_allow_html=True)

def render_header():
    """Render professional header section"""
    st.markdown("""
    <div class="main-header">
        <h1>🔒 Cybersecurity Attack Tree Generator</h1>
        <p>Enterprise-grade automated attack tree generation using AI and cybersecurity intelligence databases. 
        Transform threat modeling with comprehensive CAPEC and CVE integration.</p>
    </div>
    """, unsafe_allow_html=True)

def render_configuration_panel():
    """Render configuration panel with professional styling"""
    st.markdown("""
    <div class="config-panel">
        <h3>⚙️ System Configuration</h3>
    </div>
    """, unsafe_allow_html=True)
    
    col1, col2, col3 = st.columns([2, 2, 1])
    
    with col1:
        llm_option = st.selectbox(
            "AI Model Selection:",
            ["OpenAI GPT-4", "Groq (Free)", "Ollama (Local)"],
            help="Choose the AI model for attack vector generation"
        )
    
    with col2:
        api_key = None
        if llm_option in ["OpenAI GPT-4", "Groq (Free)"]:
            api_key = st.text_input(
                f"{llm_option.split()[0]} API Key:",
                type="password",
                help="Secure API key entry - not stored or logged"
            )
    
    with col3:
        st.markdown("### Model Status")
        if llm_option == "Ollama (Local)":
            st.success("✅ Local")
        elif api_key:
            st.success("✅ Ready")
        else:
            st.warning("⚠️ API Key Required")
    
    return llm_option, api_key

def render_input_section():
    """Render professional input section"""
    st.markdown("## 🎯 Attack Scenario Definition")
    
    col1, col2 = st.columns([3, 1])
    
    with col1:
        attack_goal = st.text_area(
            "Attack Objective:",
            placeholder="Example: Compromise IoT smart lock system to gain unauthorized physical access",
            help="Provide a detailed description of the attack objective for comprehensive analysis",
            height=100
        )
    
    with col2:
        st.markdown("### Analysis Parameters")
        max_attack_vectors = st.slider(
            "Attack Vectors:",
            min_value=3, max_value=20, value=10,
            help="Number of attack vectors to generate"
        )
        
        analysis_depth = st.selectbox(
            "Analysis Depth:",
            ["Standard", "Comprehensive", "Executive Summary"],
            index=1,
            help="Depth of analysis and reporting"
        )
    
    return attack_goal, max_attack_vectors, analysis_depth

def render_metrics_dashboard(tree):
    """Render professional metrics dashboard"""
    st.markdown("## 📊 Attack Tree Intelligence Dashboard")
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.markdown(f"""
        <div class="metric-container">
            <div class="metric-value">{tree.total_vectors}</div>
            <div class="metric-label">Attack Vectors</div>
        </div>
        """, unsafe_allow_html=True)
    
    with col2:
        mapping_pct = tree.get_statistics()['mapping_percentage']
        st.markdown(f"""
        <div class="metric-container">
            <div class="metric-value">{mapping_pct:.1f}%</div>
            <div class="metric-label">CAPEC Mapped</div>
        </div>
        """, unsafe_allow_html=True)
    
    with col3:
        risk_score = tree.get_overall_risk_score()
        st.markdown(f"""
        <div class="metric-container">
            <div class="metric-value">{risk_score:.1f}</div>
            <div class="metric-label">Risk Score</div>
        </div>
        """, unsafe_allow_html=True)
    
    with col4:
        cve_count = sum(len(v.cve_details) if v.cve_details else 0 for v in tree.attack_vectors)
        st.markdown(f"""
        <div class="metric-container">
            <div class="metric-value">{cve_count}</div>
            <div class="metric-label">CVEs Found</div>
        </div>
        """, unsafe_allow_html=True)

def get_risk_badge_class(score):
    """Determine risk badge class based on score"""
    if score >= 8.0:
        return "risk-critical"
    elif score >= 6.0:
        return "risk-high"
    elif score >= 4.0:
        return "risk-medium"
    else:
        return "risk-low"

def get_risk_label(score):
    """Get risk label based on score"""
    if score >= 8.0:
        return "CRITICAL"
    elif score >= 6.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    else:
        return "LOW"

def render_attack_vectors(tree):
    """Render attack vectors with professional styling"""
    st.markdown("## 🎯 Attack Vector Analysis")
    
    # Sort vectors by risk score (highest first)
    sorted_vectors = sorted(tree.attack_vectors, key=lambda x: x.risk_score, reverse=True)
    
    for i, vector in enumerate(sorted_vectors, 1):
        risk_class = get_risk_badge_class(vector.risk_score)
        risk_label = get_risk_label(vector.risk_score)
        
        with st.expander(f"Vector #{i}: {vector.name}", expanded=i<=3):
            col1, col2 = st.columns([3, 1])
            
            with col1:
                st.markdown(f"**Description:** {vector.description}")
                st.markdown(f"**Prerequisites:** {vector.prerequisites}")
                st.markdown(f"**Potential Impact:** {vector.potential_impact}")
                st.markdown(f"**Difficulty Level:** {vector.difficulty}")
                st.markdown(f"**Detection Difficulty:** {vector.detection_difficulty}")
            
            with col2:
                st.markdown(f"""
                <div class="risk-badge {risk_class}">
                    {risk_label} RISK
                </div>
                <p><strong>Risk Score:</strong> {vector.risk_score:.2f}/10</p>
                """, unsafe_allow_html=True)
            
            # CAPEC and CVE information in tabs
            tab1, tab2 = st.tabs(["CAPEC Mapping", "CVE Intelligence"])
            
            with tab1:
                if vector.capec_id:
                    capec_url = f"https://capec.mitre.org/data/definitions/{vector.capec_id.split('-')[-1]}.html"
                    st.markdown(f"""
                    **CAPEC ID:** [{vector.capec_id}]({capec_url})  
                    **Name:** {vector.capec_name}  
                    **Confidence:** {vector.confidence:.1%}  
                    """)
                else:
                    st.info("No CAPEC pattern mapped for this vector")
            
            with tab2:
                if vector.cve_details:
                    for cve in vector.cve_details:
                        cve_url = f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}"
                        st.markdown(f"""
                        **CVE:** [{cve.get('id')}]({cve_url})  
                        **CVSS Score:** {cve.get('cvss_v31_score', 'N/A')}  
                        **Severity:** {cve.get('cvss_v31_severity', 'N/A')}  
                        **Description:** {cve.get('description', 'No description available')[:200]}...  
                        """)
                        st.markdown("---")
                else:
                    st.info("No CVEs identified for this attack vector")

def render_executive_summary(tree, attack_goal):
    """Render executive summary section"""
    st.markdown("## 📋 Executive Summary")
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        st.markdown(f"""
        **Assessment Target:** {attack_goal}  
        **Analysis Date:** {datetime.now().strftime("%B %d, %Y")}  
        **Total Attack Vectors Identified:** {tree.total_vectors}  
        **Overall Risk Assessment:** {get_risk_label(tree.get_overall_risk_score())}  
        
        **Key Findings:**
        - {tree.capec_mapped_count} attack vectors mapped to CAPEC patterns ({tree.get_statistics()['mapping_percentage']:.1f}% coverage)
        - {sum(len(v.cve_details) if v.cve_details else 0 for v in tree.attack_vectors)} known vulnerabilities (CVEs) identified
        - Risk scores range from {min(v.risk_score for v in tree.attack_vectors):.1f} to {max(v.risk_score for v in tree.attack_vectors):.1f}
        """)
    
    with col2:
        # Risk distribution chart
        risk_levels = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
        for vector in tree.attack_vectors:
            level = get_risk_label(vector.risk_score)
            if level == 'CRITICAL':
                risk_levels['Critical'] += 1
            elif level == 'HIGH':
                risk_levels['High'] += 1
            elif level == 'MEDIUM':
                risk_levels['Medium'] += 1
            else:
                risk_levels['Low'] += 1
        
        df = pd.DataFrame(list(risk_levels.items()), columns=['Risk Level', 'Count'])
        fig = px.pie(df, values='Count', names='Risk Level', 
                    title="Risk Distribution",
                    color_discrete_map={
                        'Critical': '#dc3545',
                        'High': '#fd7e14', 
                        'Medium': '#ffc107',
                        'Low': '#28a745'
                    })
        st.plotly_chart(fig, use_container_width=True)

def render_footer():
    """Render professional footer"""
    st.markdown("""
    <div class="footer">
        <p><strong>Cybersecurity Attack Tree Generator v2.0</strong></p>
        <p>Powered by AI • CAPEC Database • CVE Intelligence • Enterprise Ready</p>
        <p>Generated on """ + datetime.now().strftime("%B %d, %Y at %I:%M %p") + """</p>
    </div>
    """, unsafe_allow_html=True)

def main():
    """Enhanced main application function with professional UI"""
    
    # Page configuration
    st.set_page_config(
        page_title="Cybersecurity Attack Tree Generator - Enterprise Edition",
        
        layout="wide",
        initial_sidebar_state="collapsed"
    )
    
    # Load custom CSS
    load_custom_css()
    
    # Render header
    render_header()
    
    # Configuration panel
    llm_option, api_key = render_configuration_panel()
    
    # Input section
    attack_goal, max_attack_vectors, analysis_depth = render_input_section()
    
    # Main generation button
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        generate_button = st.button(
            " Generate Professional Attack Tree Analysis",
            type="primary",
            use_container_width=True
        )
    
    if generate_button:
        if not attack_goal.strip():
            st.error("⚠️ Please provide an attack objective before proceeding.")
            return
        
        if llm_option in ["OpenAI GPT-4", "Groq (Free)"] and not api_key:
            st.error(f"⚠️ {llm_option.split()[0]} API key is required for this model.")
            return
        
        try:
            # Progress tracking
            progress_bar = st.progress(0)
            status_text = st.empty()
            
            # Initialize components
            status_text.text("🔧 Initializing AI and database components...")
            progress_bar.progress(0.1)
            
            llm_integrator = LLMIntegrator(llm_option, api_key)
            visualizer = TreeVisualizer()
            capec_manager = CapecManager()
            cve_manager = CVEManager()
            
            # Generate attack vectors
            status_text.text("🤖 AI analyzing attack surface and generating vectors...")
            progress_bar.progress(0.3)
            
            attack_vectors_data = llm_integrator.generate_attack_vectors(
                attack_goal, max_vectors=max_attack_vectors
            )
            
            if not attack_vectors_data:
                st.error("❌ Failed to generate attack vectors. Please check your configuration and try again.")
                return
            
            # Create attack tree
            tree = AttackTree(attack_goal)
            progress_bar.progress(0.5)
            
            # Process vectors
            status_text.text("🗺️ Mapping attack vectors to CAPEC patterns...")
            
            for i, vector_data in enumerate(attack_vectors_data):
                vector_obj = tree.add_attack_vector(vector_data)
                
                # CAPEC mapping
                match = capec_manager.find_best_match(
                    attack_name=vector_obj.name,
                    attack_description=vector_obj.description
                )
                
                if match:
                    vector_obj.add_capec_mapping(
                        capec_id=match['id'],
                        capec_name=match['name'],
                        capec_description=match['description'],
                        confidence=match['confidence']
                    )
                    
                    # CVE integration
                    capec_numeric_id = match['id'].split('-')[-1]
                    cves = cve_manager.find_cves_for_capec(
                        capec_id=capec_numeric_id,
                        capec_name=match['name'],
                        capec_description=match['description']
                    )
                    if cves:
                        vector_obj.cve_details = cves
                
                vector_obj.calculate_risk_score()
                # Calculate progress as decimal between 0.5 and 0.9
                progress_value = 0.5 + (0.4 * (i + 1) / len(attack_vectors_data))
                progress_bar.progress(progress_value)
            
            status_text.text("✅ Analysis complete! Generating professional report...")
            progress_bar.progress(1.0)
            
            # Clear progress indicators
            progress_bar.empty()
            status_text.empty()
            
            # Success message
            st.markdown(f"""
            <div class="status-success">
                <strong>✅ Analysis Complete!</strong> Successfully generated {len(attack_vectors_data)} attack vectors 
                with {tree.capec_mapped_count} CAPEC mappings and comprehensive risk assessment.
            </div>
            """, unsafe_allow_html=True)
            
            # Render results
            render_metrics_dashboard(tree)
            
            # Analysis tabs
            tab1, tab2, tab3, tab4 = st.tabs([
                "📊 Executive Summary", 
                "🎯 Attack Vector Details", 
                "🔍 Threat Landscape", 
                "📄 Export Report"
            ])
            
            with tab1:
                render_executive_summary(tree, attack_goal)
            
            with tab2:
                render_attack_vectors(tree)
            
            with tab3:
                st.markdown("## 🔍 Threat Landscape Overview")
                visualizer.display_tree_summary(tree)
                visualizer.display_interactive_tree(tree)
            
            with tab4:
                st.markdown("## 📄 Professional Report Generation")
                
                col1, col2 = st.columns(2)
                with col1:
                    if st.button("Generate Executive Report", type="primary"):
                        report_content = tree.export_summary()
                        st.download_button(
                            label="📥 Download Executive Report",
                            data=report_content,
                            file_name=f"attack_tree_executive_report_{datetime.now().strftime('%Y%m%d_%H%M')}.md",
                            mime="text/markdown"
                        )
                        
                with col2:
                    if st.button("Generate Technical Report", type="secondary"):
                        # Enhanced technical report
                        # Create detailed report content
                        risk_details = "\n".join([f"### {v.name} (Risk: {v.risk_score:.2f})\n{v.description}\n" for v in tree.attack_vectors])
                        detailed_report = f"""# Technical Attack Tree Analysis Report
                        
**Target:** {attack_goal}
**Generated:** {datetime.now().strftime("%B %d, %Y at %I:%M %p")}
**Analysis Depth:** {analysis_depth}

{tree.export_summary()}

## Detailed Risk Assessment
{risk_details}
                        """
                        st.download_button(
                            label="📥 Download Technical Report", 
                            data=detailed_report,
                            file_name=f"attack_tree_technical_report_{datetime.now().strftime('%Y%m%d_%H%M')}.md",
                            mime="text/markdown"
                        )
                
        except Exception as e:
            st.error(f"❌ Analysis failed: {str(e)}")
            st.markdown("""
            <div class="status-warning">
                <strong>Troubleshooting:</strong> This error may be due to API connectivity issues, 
                configuration problems, or first-time model downloads. Please verify your settings and try again.
            </div>
            """, unsafe_allow_html=True)
    
    # Information section
    with st.expander("📘 About This Enterprise Solution"):
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("""
            ** Key Features:**
            - AI-powered attack vector generation
            - CAPEC pattern mapping and analysis
            - CVE vulnerability integration
            - Professional risk scoring
            - Interactive threat visualization
            - Executive and technical reporting
            """)
        
        with col2:
            st.markdown("""
            **🏢 Enterprise Benefits:**
            - Accelerated threat modeling
            - Standardized security assessments
            - Comprehensive vulnerability coverage
            - Professional documentation
            - Risk-based prioritization
            - Stakeholder-ready presentations
            """)
    
    # Render footer
    render_footer()

if __name__ == "__main__":
    main()