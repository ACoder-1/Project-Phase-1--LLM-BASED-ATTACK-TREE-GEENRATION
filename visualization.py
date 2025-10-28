"""
Attack Tree Visualization Module

This module handles the visualization of attack trees using various
graphing libraries and provides interactive displays.
"""

import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import networkx as nx
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import streamlit as st
from typing import List, Dict, Any, Tuple
import numpy as np

from attack_tree import AttackTree, AttackVector


class TreeVisualizer:
    """Handles visualization of attack trees"""
    
    def __init__(self):
        """Initialize visualizer with color schemes and styles"""
        self.risk_colors = {
            "Critical": "#FF0000",  # Red
            "High": "#FF6600",      # Orange-Red
            "Medium": "#FFAA00",    # Orange
            "Low": "#FFFF00",       # Yellow
            "Unknown": "#CCCCCC"    # Gray
        }
        
        self.difficulty_colors = {
            "High": "#8B0000",      # Dark Red
            "Medium": "#FF8C00",    # Dark Orange
            "Low": "#32CD32"        # Lime Green
        }
    
    def create_network_graph(self, tree: AttackTree) -> go.Figure:
        """
        Create an interactive network graph using Plotly
        
        Args:
            tree: AttackTree object to visualize
            
        Returns:
            Plotly figure object
        """
        # Create NetworkX graph
        G = nx.Graph()
        
        # Add root node (attack goal)
        G.add_node("ROOT", 
                  label=tree.goal,
                  node_type="goal",
                  risk_level="",
                  size=30)
        
        # Add attack vector nodes
        for i, vector in enumerate(tree.attack_vectors):
            node_id = f"VECTOR_{i}"
            G.add_node(node_id,
                      label=vector.name,
                      node_type="vector",
                      difficulty=vector.difficulty,
                      description=vector.description,
                      capec_id=vector.capec_id or "Not mapped",
                      size=20)
            
            # Connect to root
            G.add_edge("ROOT", node_id)
        
        # Calculate layout
        pos = nx.spring_layout(G, k=3, iterations=50)
        
        # Prepare data for Plotly
        edge_x = []
        edge_y = []
        for edge in G.edges():
            x0, y0 = pos[edge[0]]
            x1, y1 = pos[edge[1]]
            edge_x.extend([x0, x1, None])
            edge_y.extend([y0, y1, None])
        
        # Create edge trace
        edge_trace = go.Scatter(x=edge_x, y=edge_y,
                              line=dict(width=2, color='#888'),
                              hoverinfo='none',
                              mode='lines')
        
        # Create node traces (separate by type for different styling)
        root_trace = self._create_root_node_trace(G, pos)
        vector_trace = self._create_vector_node_trace(G, pos)
        
        # Create figure
        fig = go.Figure(data=[edge_trace, root_trace, vector_trace],
                       layout=go.Layout(
                           title=f"Attack Tree: {tree.goal}",
                           titlefont_size=16,
                           showlegend=True,
                           hovermode='closest',
                           margin=dict(b=20,l=5,r=5,t=40),
                           annotations=[ dict(
                               text="Interactive Attack Tree - Hover over nodes for details",
                               showarrow=False,
                               xref="paper", yref="paper",
                               x=0.005, y=-0.002,
                               xanchor="left", yanchor="bottom",
                               font=dict(color="#888", size=12)
                           )],
                           xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                           yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                           plot_bgcolor='white'))
        
        return fig
    
    def _create_root_node_trace(self, G, pos) -> go.Scatter:
        """Create trace for root node"""
        x, y = pos["ROOT"]
        
        return go.Scatter(x=[x], y=[y],
                         mode='markers+text',
                         marker=dict(size=30,
                                   color='darkblue',
                                   line=dict(width=2, color='black')),
                         text=[G.nodes["ROOT"]["label"][:20] + "..." if len(G.nodes["ROOT"]["label"]) > 20 else G.nodes["ROOT"]["label"]],
                         textposition="middle center",
                         textfont=dict(color="white", size=10),
                         hoverinfo='text',
                         hovertext=f"Attack Goal: {G.nodes['ROOT']['label']}",
                         name="Attack Goal")
    
    def _create_vector_node_trace(self, G, pos) -> go.Scatter:
        """Create trace for attack vector nodes"""
        node_x = []
        node_y = []
        node_colors = []
        node_sizes = []
        node_text = []
        hover_text = []
        
        for node in G.nodes():
            if node != "ROOT":
                x, y = pos[node]
                node_x.append(x)
                node_y.append(y)
                
                # Color by difficulty
                difficulty = G.nodes[node]["difficulty"]
                node_colors.append(self.difficulty_colors.get(difficulty, "#CCCCCC"))
                
                # Fixed size for all nodes
                node_sizes.append(20)
                
                # Label text
                label = G.nodes[node]["label"]
                short_label = label[:15] + "..." if len(label) > 15 else label
                node_text.append(short_label)
                
                # Hover text
                hover_info = f"""
                <b>{label}</b><br>
                Difficulty: {difficulty}<br>
                CAPEC ID: {G.nodes[node]['capec_id']}<br>
                Description: {G.nodes[node]['description'][:100]}{'...' if len(G.nodes[node]['description']) > 100 else ''}
                """
                hover_text.append(hover_info)
        
        return go.Scatter(x=node_x, y=node_y,
                         mode='markers+text',
                         marker=dict(size=node_sizes,
                                   color=node_colors,
                                   line=dict(width=1, color='black')),
                         text=node_text,
                         textposition="bottom center",
                         textfont=dict(size=8),
                         hoverinfo='text',
                         hovertext=hover_text,
                         name="Attack Vectors")
    
    
    
    def display_tree_summary(self, tree: AttackTree):
        """Display comprehensive tree summary in Streamlit"""
        st.subheader("📊 Attack Tree Statistics")
        
        # Statistics columns
        col1, col2 = st.columns(2)
        
        with col1:
            st.metric("Total Vectors", tree.total_vectors)
        
        with col2:
            st.metric("CAPEC Mapped", 
                     f"{tree.capec_mapped_count}/{tree.total_vectors}",
                     f"{(tree.capec_mapped_count/max(tree.total_vectors,1)*100):.1f}%")
    
    def display_interactive_tree(self, tree: AttackTree):
        """Display interactive tree visualization"""
        st.subheader("🌳 Interactive Attack Tree")
        
        if not tree.attack_vectors:
            st.warning("No attack vectors to display. Generate some attack vectors first!")
            return
        
        # Display the network graph
        fig = self.create_network_graph(tree)
        st.plotly_chart(fig, use_container_width=True)
    
    def export_visualization(self, tree: AttackTree, filename: str, format: str = "html"):
        """Export visualization to file"""
        fig = self.create_network_graph(tree)
        
        if format.lower() == "html":
            fig.write_html(filename)
        elif format.lower() == "png":
            fig.write_image(filename)
        elif format.lower() == "pdf":
            fig.write_image(filename)
        else:
            raise ValueError(f"Unsupported format: {format}")


