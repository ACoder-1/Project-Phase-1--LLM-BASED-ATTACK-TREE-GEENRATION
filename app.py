"""
Cybersecurity Attack Tree Generator
Main Streamlit Application

This is the entry point for our attack tree generation system.
"""

import streamlit as st
import sys
import os
from typing import Optional
# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.llm_integration import LLMIntegrator
from src.attack_tree import AttackTree
from src.visualization import TreeVisualizer
from src.capec_manager import CapecManager
from src.cve_manager import CVEManager

def main():
    """Main application function"""
    
    # --- Page Configuration ---
    st.set_page_config(
        page_title="Cybersecurity Attack Tree Generator",
        page_icon="🔒",
        layout="wide",
        initial_sidebar_state="expanded"
    )
    
    # --- Title and Description ---
    st.title("🔒 Cybersecurity Attack Tree Generator")
    st.markdown("""
    **Generate automated attack trees using AI and cybersecurity databases**
    
    This tool helps security analysts quickly understand and visualize potential attack vectors 
    by combining Large Language Models with CAPEC and CVE databases.
    """)
    
    # --- Sidebar Configuration ---
    st.sidebar.header("⚙️ Configuration")
    
    llm_option = st.sidebar.selectbox(
        "Choose AI Model:",
        ["OpenAI GPT-4", "Groq (Free)", "Ollama (Local)"]
    )
    
    api_key = None
    if llm_option in ["OpenAI GPT-4", "Groq (Free)"]:
        api_key = st.sidebar.text_input(
            f"Enter {llm_option.split()[0]} API Key:", 
            type="password",
            help="Your API key will be used securely and not stored."
        )
    
    

    # --- Main Input Section ---
    st.header("🎯 Attack Goal Input")
    
    attack_goal = st.text_input(
        "Describe the attack goal:",
        placeholder="e.g., 'Compromise IoT smart lock', 'Gain remote access to corporate network'",
        help="Describe what an attacker wants to achieve"
    )
    
    col1, col2 = st.columns(2)
    with col1:
        max_attack_vectors = st.number_input(
            "Maximum attack vectors to generate:",
            min_value=3, max_value=15, value=8,
            help="How many different attack methods to generate"
        )
    
    
    # --- Generate Button and Main Logic ---
    if st.button("🚀 Generate Attack Tree", type="primary"):
        if not attack_goal.strip():
            st.error("Please enter an attack goal first!")
            return
        if llm_option in ["OpenAI GPT-4", "Groq (Free)"] and not api_key:
            st.error(f"Please provide your {llm_option.split()[0]} API key!")
            return
        
        try:
            with st.spinner("Initializing components..."):
                llm_integrator = LLMIntegrator(llm_option, api_key)
                visualizer = TreeVisualizer()
                capec_manager = CapecManager()
                cve_manager = CVEManager()

            with st.spinner("🤖 AI is brainstorming attack vectors..."):
                attack_vectors_data = llm_integrator.generate_attack_vectors(
                    attack_goal, max_vectors=max_attack_vectors
                )
            
            if not attack_vectors_data:
                st.error("Failed to generate attack vectors. Please try again.")
                return

            st.success(f"Generated {len(attack_vectors_data)} initial attack vectors!")
            
            tree = AttackTree(attack_goal)
            
            with st.spinner("Mapping attack vectors to CAPEC database..."):
                for vector_data in attack_vectors_data:
                    vector_obj = tree.add_attack_vector(vector_data)
                    
                    # Find and add CAPEC mapping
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
                        
                        # Extract numeric CAPEC ID
                        capec_numeric_id = match['id'].split('-')[-1]

                        # Find and add CVE mapping
                        st.spinner(f"Searching CVEs for CAPEC-{capec_numeric_id}...")
                        cves = cve_manager.find_cves_for_capec(
                            capec_id=capec_numeric_id,
                            capec_name=match['name'],
                            capec_description=match['description']
                        )
                        if cves:
                            vector_obj.cve_details = cves
                            st.success(f"Found {len(cves)} CVEs for {vector_obj.name}.")

                        # Calculate risk score after all data is populated
                        vector_obj.calculate_risk_score()

            st.success("Finished mapping to CAPEC and calculating risk scores.")

            # --- Display Results ---
            st.subheader("📊 Attack Tree Analysis")

            tab1, tab2, tab3 = st.tabs(["Summary & Visualization", "Attack Vector Details", "Report & Export"])

            with tab1:
                st.markdown("### Overall Attack Tree Summary")
                col_total, col_mapped, col_risk = st.columns(3)
                with col_total:
                    st.metric(label="Total Attack Vectors", value=tree.total_vectors)
                with col_mapped:
                    st.metric(label="CAPEC Mapped", value=f"{tree.capec_mapped_count} ({tree.get_statistics()['mapping_percentage']:.1f}%)")
                with col_risk:
                    st.metric(label="Overall Risk Score", value=f"{tree.get_overall_risk_score():.2f}")

                visualizer.display_tree_summary(tree)
                visualizer.display_interactive_tree(tree)

            with tab2:
                st.markdown("### Detailed Attack Vector Information")
                for i, vector in enumerate(tree.attack_vectors, 1):
                    with st.expander(f"Attack Vector {i}: {vector.name} (Risk Score: {vector.risk_score:.2f})"):
                        st.write(f"**Description:** {vector.description}")
                        st.write(f"**Difficulty:** {vector.difficulty}")
                        st.write(f"**Prerequisites:** {vector.prerequisites}")
                        st.write(f"**Potential Impact:** {vector.potential_impact}")
                        st.write(f"**Detection Difficulty:** {vector.detection_difficulty}")

                        st.markdown("---_CAPEC Information_---")
                        if vector.capec_id:
                            capec_url = f"https://capec.mitre.org/data/definitions/{vector.capec_id.split('-')[-1]}.html"
                            st.markdown(f"**ID:** [{vector.capec_id}]({capec_url})", unsafe_allow_html=True)
                            st.markdown(f"**Name:** {vector.capec_name}")
                            st.markdown(f"**Mapping Confidence:** {vector.confidence:.2%}")
                        else:
                            st.info("No relevant CAPEC pattern found.")

                        st.markdown("---_CVE Information_---")
                        if vector.cve_details:
                            for cve_data in vector.cve_details:
                                st.markdown(f"**ID:** [{cve_data.get('id')}](https://nvd.nist.gov/vuln/detail/{cve_data.get('id')})")
                                st.markdown(f"**Description:** {cve_data.get('description')}")
                                if cve_data.get('cvss_v31_severity'):
                                    st.markdown(f"**CVSS v3.1 Severity:** {cve_data.get('cvss_v31_severity')}")
                                    st.markdown(f"**CVSS v3.1 Score:** {cve_data.get('cvss_v31_score')}")
                                else:
                                    st.info("CVSS v3.1 data not available.")
                        else:
                            st.info("No relevant CVE found.")
            
            with tab3:
                st.markdown("### Report and Export")
                st.write("Generate a comprehensive report of the attack tree analysis.")
                if st.button("Generate Report (Markdown)"):
                    report_content = tree.export_summary() # Assuming export_summary is enhanced
                    st.download_button(
                        label="Download Report",
                        data=report_content,
                        file_name="attack_tree_report.md",
                        mime="text/markdown"
                    )
                    st.code(report_content, language="markdown")

                        
        except Exception as e:
            st.error(f"An error occurred: {str(e)}")
            st.info("This might be due to API connectivity, configuration issues, or first-time model downloads.")

    # --- Information Section ---
    with st.expander("ℹ️ How it works"):
        st.markdown("""
        **This tool works in several steps:**
        
        1. **AI Generation:** Uses Large Language Models to brainstorm attack vectors
        2. **CAPEC Mapping:** Maps generated attacks to standardized patterns
        3. **CVE Integration:** Incorporates known vulnerabilities (CVEs) into attack details.
        4. **Visualization:** Creates interactive attack tree diagrams
        
        **Current Status:** CVE Integration (Phase 4 of 6)
        """)

if __name__ == "__main__":
    main()
